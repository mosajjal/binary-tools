# Wireshark package

Wireshark's command-line tools, version 5.0.0, as static binaries for x64 and ARMv7.

* `tshark` is the command-line equivalent of Wireshark: capture, decode and filter packets
* `dumpcap` captures network traffic to a file. `tshark` runs it to capture, so keep the two in the same directory
* `capinfos` reads a capture file and prints statistics about it
* `captype` prints the file type of capture files
* `editcap` edits capture files and converts them between formats
* `mergecap` merges several capture files into one
* `reordercap` reorders a capture file by timestamp
* `text2pcap` builds a capture file from an ASCII hexdump of packets
* `randpkt` generates random packets

Built with libpcap, Lua, zlib, zstd, LZ4, brotli, Snappy and nghttp2.
Built without GnuTLS, Kerberos, libssh and libsmi, so TLS decryption from an RSA private key is not available.

`rawshark`, `dftest`, `sharkd` and `tfshark` shipped with the 2.6.17 build and are no longer included.

`tshark` prints a "JSON Dictionary" notice on start because Wireshark's data files are not shipped next to it. It is harmless.

Source: [Wireshark website](https://wiki.wireshark.org/Tools)
