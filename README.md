# Distributed File Retrieval System (P2P + Multicast Index)

A C-based distributed file sharing and retrieval system:
- Clients **publish (upload) local files** as **content-addressed chunks** (SHA-256).
- A lightweight **index server** listens via **UDP multicast** and maintains which peers own each chunk/file.
- Clients can **list/query files** and **download missing chunks** from other peers over **TCP**, then **reconstruct and verify** the final file.

## Features
- **Content-addressed chunks**: split files into fixed-size chunks and hash each chunk (SHA-256)
- **File integrity**: verify chunk hashes and the final reconstructed file hash
- **Peer-to-peer transfer**: download chunks from peers over TCP
- **Multicast discovery/indexing**: clients communicate with an index server using UDP multicast
- **Concurrent serving**: clients can serve chunk requests while downloading (thread-based)

## Tech Stack
- C
- TCP / UDP (Multicast)
- POSIX Threads (pthreads)
- OpenSSL (SHA-256)
- cJSON (JSON message format)

## Project Structure
- `server7.c` - index server (multicast listener + in-memory index)
- `client7.c` - client (publish/query/download + chunk-serving thread)
- `Makefile` - build rules

## Build
```bash
make
