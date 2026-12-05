use alloc::vec;

use smoltcp::socket::tcp;

use crate::netcore;

mod listener;
mod stream;

pub use listener::{ListenerHandle, TcpListenerState};

impl netcore::Netstack {
    fn tcp_buffer(&self) -> tcp::SocketBuffer<'static> {
        tcp::SocketBuffer::new(vec![0; self.config.tcp_buffer_size])
    }

    /// A new TCP socket with this stack's buffers and options. An accepted connection is
    /// its listening socket, so it carries the same options.
    fn tcp_socket(&self) -> tcp::Socket<'static> {
        let mut socket = tcp::Socket::new(self.tcp_buffer(), self.tcp_buffer());
        if self.config.tcp_nodelay {
            socket.set_nagle_enabled(false);
            socket.set_ack_delay(None);
        }
        socket
    }
}
