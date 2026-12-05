use alloc::vec;

use smoltcp::socket::tcp;

use crate::netcore;

mod listener;
mod stream;

pub use listener::{ListenerHandle, TcpListenerState};

impl netcore::Netstack {
    /// A new TCP socket with the buffers and options `config` names. An accepted connection
    /// is its listening socket, so it carries the same options. Takes the config alone so a
    /// caller holding another field of the stack mutably can still make one.
    fn tcp_socket(config: &netcore::Config) -> tcp::Socket<'static> {
        let buffer = || tcp::SocketBuffer::new(vec![0; config.tcp_buffer_size]);
        let mut socket = tcp::Socket::new(buffer(), buffer());
        if config.tcp_nodelay {
            socket.set_nagle_enabled(false);
            socket.set_ack_delay(None);
        }
        socket
    }
}
