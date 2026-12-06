# I/O Handling for OConn

There are several situations and they should all be handled differently


We should distinguish between blocking and non-blocking clients, and whether
they are in SSL mode or not. Note that there is no such a thing as a 'blocking'
or 'non-blocking' client, only a blocking and non-blocking call, since sockets
can be changed at any time to be blocking or non-blocking.


The basic (non-Barnacle) flow is the client sends bytes to be written as a
request, and then the server receives those bytes, and then sends those bytes
back. The client then reads the server's bytes back as a response.

Barnacle buffers the client request and inspects it to see if those bytes
should be handled by the cache. In doing so, it reports success to the client
and fakes the number of bytes written to the network. As such, Barnacle (agent)
remains responsible for eventually writing those bytes to the network.

When a packet's last bytes are written via `send` (or `SSL_write`), agent
intercepts it, parses it, and makes a decision (if a decision has not yet
already been inferred). If the packet is to be sent to the origin server, then
it should try to -- at this point, send the entire packet (again, subject to
the client's flags and so on).

If the query should be handled by the barnacle cache system then we enter into
a different code path, where the socket is spliced and the `CACHE_GET`
command is issued and so on -- and the write path returns success.

If the query should not be handled by barnacle, then we try to flush the
buffer in the client's final write call (we can tell if it's the final call
by parsing the packet and seeing if the packet's end is located there).

When we hit the final call, and the query is not handled by the cache, then
if this is a blocking call (or socket) then we need to wait until all the data
is flushed by passing the entire buffer to write (or SSL_write).

The function should loop until all the bytes are sent or until an error is
received.

Once an error is received, the agent should record the number of bytes the
client requested to send. When the (wrapped) write call is invoked again, we
ignore this many bytes from the client, because we assume it to be the same
buffer as before which we already have buffered internally. We do not parse it
again.

This way, whether it's an EWOULDBLOCK or an SSL_ERR_WANT_READ, we can be sure
that the client will poke us again, and we don't need to maintain internal
state on the OConn about it.

It's up to the implementation if it wants to begin splicing and CACHE_GET in
the write flow or in the read flow.

## `CACHE_GET` Flow

Splicing of the socket and the initial `CACHE_GET` request can be done within
the final write call, but the actual reading of the request must happen on the
write path.

We should assume the daemon's write buffer always has space, so the SENDING
of `CACHE_GET` is always non-blocking.

In the case of having to send the request back to the origin server, we
write to the real origin in another thread (using a dedicated event loop),
and then monitor the socket back in the client thread once the request is 
sent and it becomes readable again

In the case of SSL, we don't need to use a different thread, because we can
use SSL_write (or SSL_write_ex), and it will naturally return and the client
needs to be prepared to handle it; so the added thread is only in the case of
normal send/recv