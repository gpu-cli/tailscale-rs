use bytes::Bytes;
use smoltcp::{iface::SocketHandle, socket::tcp};

use crate::netcore::{
    Netstack,
    command::{
        Error, Response,
        tcp::stream::{Command as TcpStreamCommand, Drained, Response as TcpStreamResponse},
    },
};

impl Netstack {
    /// Process a TCP stream command.
    #[tracing::instrument(skip_all, fields(?cmd, ?handle), level = "debug")]
    pub(crate) fn process_tcp_stream(
        &mut self,
        cmd: TcpStreamCommand,
        handle: Option<SocketHandle>,
    ) -> Response {
        match cmd {
            TcpStreamCommand::Connect {
                remote_endpoint,
                local_endpoint,
            } => {
                if remote_endpoint.is_ipv4() != local_endpoint.is_ipv4() {
                    return Response::Error(Error::wrong_ip_version());
                }

                // Only occurs if we're polling a `WouldBlock`.
                if let Some(handle) = handle {
                    return self.check_conn(
                        handle,
                        TcpStreamCommand::Connect {
                            local_endpoint,
                            remote_endpoint,
                        },
                    );
                }

                let mut sock = Self::tcp_socket(&self.config);

                if let Err(e) = sock.connect(self.iface.context(), remote_endpoint, local_endpoint)
                {
                    tracing::error!(error = %e, "tcp connect");
                    return Response::Error(e.into());
                }

                let handle = self.socket_set.add(sock);

                Response::WouldBlock {
                    handle: Some(handle),
                    command: TcpStreamCommand::Connect {
                        local_endpoint,
                        remote_endpoint,
                    }
                    .into(),
                }
            }

            TcpStreamCommand::Send { buf } => {
                let handle = handle.unwrap();
                let sock = self.socket_set.get_mut::<tcp::Socket>(handle);

                match sock.send_slice(&buf) {
                    Ok(0) => Response::WouldBlock {
                        handle: Some(handle),
                        command: TcpStreamCommand::Send { buf }.into(),
                    },
                    Ok(n) => TcpStreamResponse::Sent { n }.into(),
                    Err(tcp::SendError::InvalidState) => {
                        tracing::error!(state = %sock.state(), "invalid socket state for send");
                        Response::Error(Error::invalid_socket_state())
                    }
                }
            }

            TcpStreamCommand::Recv { max_len } => {
                let handle = handle.unwrap();
                let sock = self.socket_set.get_mut::<tcp::Socket>(handle);

                match sock.recv(|buf| {
                    let mut len = buf.len();

                    if let Some(max_len) = max_len {
                        len = len.min(max_len);
                    }

                    (len, Bytes::copy_from_slice(&buf[..len]))
                }) {
                    Ok(buf) if buf.is_empty() => Response::WouldBlock {
                        handle: Some(handle),
                        command: TcpStreamCommand::Recv { max_len }.into(),
                    },
                    Ok(buf) => TcpStreamResponse::Recv { buf }.into(),
                    Err(tcp::RecvError::Finished) => TcpStreamResponse::Finished.into(),
                    Err(tcp::RecvError::InvalidState) => {
                        tracing::error!(state = %sock.state(), "invalid socket state for recv");
                        Response::Error(Error::invalid_socket_state())
                    }
                }
            }

            TcpStreamCommand::Drain { queue, close } => {
                let handle = handle.unwrap();
                let socket_set = core::cell::RefCell::new(&mut self.socket_set);

                // The socket is touched only while bytes are queued or a writer waits:
                // both exist only while the stream does, so a drain that outlives it
                // never reaches a closed (or reused) handle.
                let left = queue.drain(
                    |bytes| {
                        let mut set = socket_set.borrow_mut();
                        let sock = set.get_mut::<tcp::Socket>(handle);
                        sock.send_slice(bytes)
                            .map_err(|tcp::SendError::InvalidState| {
                                tracing::error!(state = %sock.state(), "invalid socket state for send");
                            })
                    },
                    || {
                        let set = socket_set.borrow();
                        let sock = set.get::<tcp::Socket>(handle);
                        sock.may_send().then(|| sock.send_queue())
                    },
                );

                match left {
                    Drained::More => Response::WouldBlock {
                        handle: Some(handle),
                        command: TcpStreamCommand::Drain { queue, close }.into(),
                    },
                    Drained::Empty => {
                        if close {
                            self.close_tcp(handle);
                        }
                        Response::Ok
                    }
                    Drained::Failed => {
                        if close {
                            self.close_tcp(handle);
                        }
                        Response::Error(Error::invalid_socket_state())
                    }
                }
            }

            TcpStreamCommand::Close => {
                self.close_tcp(handle.unwrap());
                Response::Ok
            }
        }
    }

    fn close_tcp(&mut self, handle: SocketHandle) {
        let sock = self.socket_set.get_mut::<tcp::Socket>(handle);
        sock.close();

        self.pending_tcp_closes.push(handle);
    }

    /// Give up a connection whose caller went away before it had the stream.
    pub(crate) fn abort_tcp(&mut self, handle: SocketHandle) {
        self.socket_set.get_mut::<tcp::Socket>(handle).abort();
        self.pending_tcp_closes.push(handle);
    }

    /// Drop all TCP sockets that have finished closing.
    #[tracing::instrument(skip_all)]
    pub(crate) fn drain_tcp_closes(&mut self) {
        self.pending_tcp_closes.retain(|&handle| {
            let state = {
                let sock = self.socket_set.get::<tcp::Socket>(handle);
                sock.state()
            };

            let should_remove = state == tcp::State::Closed;
            if should_remove {
                self.socket_set.remove(handle);
            }

            !should_remove
        });
    }

    fn check_conn(&mut self, handle: SocketHandle, orig_cmd: TcpStreamCommand) -> Response {
        let sock = self.socket_set.get_mut::<tcp::Socket>(handle);

        match sock.state() {
            tcp::State::Established => {
                tracing::trace!("connection succeeded");
                TcpStreamResponse::Connected {
                    handle,
                    send_buffer: self.config.tcp_buffer_size,
                }
                .into()
            }

            tcp::State::SynReceived | tcp::State::SynSent => Response::WouldBlock {
                handle: Some(handle),
                command: orig_cmd.into(),
            },

            _ => {
                tracing::warn!("connecting socket was reset or closed");
                self.pending_tcp_closes.push(handle);
                Response::Error(Error::ConnectionReset)
            }
        }
    }
}
