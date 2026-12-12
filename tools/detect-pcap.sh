#!/bin/sh
# detect-pcap.sh - find libpcap headers and library for the Makefile.
#
#	usage: sh tools/detect-pcap.sh cflags | libs | check
#
# Keep it POSIX sh and free of make syntax: the Makefile calls this through
# backquote substitution, which both bmake and GNU make understand.

inc=
for d in /usr/include /usr/local/include; do
	[ -f "$d/pcap.h" ] || continue
	inc=$d
	break
done

lib=
for d in /usr/lib /usr/local/lib; do
	if [ -e "$d/libpcap.so" ] || [ -e "$d/libpcap.so.1" ] ||
	    [ -e "$d/libpcap.a" ] || [ -e "$d/libpcap.dylib" ]; then
		lib=$d
		break
	fi
done

case "$1" in
cflags)
	if [ -n "$inc" ] && [ "$inc" != /usr/include ]; then
		printf -- '-I%s\n' "$inc"
	fi
	;;
libs)
	if [ -n "$lib" ] && [ "$lib" != /usr/lib ]; then
		printf -- '-L%s ' "$lib"
	fi
	printf -- '-lpcap\n'
	;;
check)
	if [ -z "$inc" ] || [ -z "$lib" ]; then
		cat >&2 <<EOF
libpcap not found.
  headers (pcap.h):  ${inc:-missing}
  library:           ${lib:-missing}
Install it:
  OPNsense / FreeBSD:  pkg install libpcap
  then build with:     make PCAP_CPPFLAGS=-I/usr/local/include \\
                           PCAP_LIBS=-L/usr/local/lib
EOF
		exit 1
	fi
	printf 'wan6mon %s: libpcap headers in %s, library in %s\n' \
	    "${PROG:-wan6mon}" "$inc" "$lib"
	;;
*)
	echo "usage: $0 cflags|libs|check" >&2
	exit 2
	;;
esac
