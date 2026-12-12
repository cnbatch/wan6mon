# wan6mon - WAN IPv6 (DHCPv6-PD) watchdog for OPNsense / FreeBSD
#
#   make                build ./wan6mon in this directory
#   make test           generate pcap fixtures and run the self-tests
#   make install        install binary + sample config + rc.d script
#   make deinstall      remove them again
#   make clean          remove build products
#   make help           this list
#
# Works with the BSD make in base and with GNU make: the rules below are
# deliberately plain (no pattern rules, no GNU make functions).
#
# libpcap is part of FreeBSD 13+/OPNsense base.  tools/detect-pcap.sh also
# finds a libpcap installed from packages; to say so by hand:
#
#   make PCAP_CPPFLAGS=-I/usr/local/include PCAP_LIBS=-L/usr/local/lib

PROG	 = wan6mon
VERSION	 = 1.0.0

PREFIX	 ?= /usr/local
SBINDIR	 ?= ${PREFIX}/sbin
ETCDIR	 ?= ${PREFIX}/etc
RCDIR	 ?= ${PREFIX}/etc/rc.d
DESTDIR	 ?=

# FreeBSD make chdir()s into ./obj when that directory exists; keep it away.
MAKEOBJDIR = ${.CURDIR}
BUILD	 = .build

CXX ?= c++
# The flags we require.  Your own CXXFLAGS (from the environment or the
# command line) are appended, so `make CXXFLAGS=-O0` still works.
CXXSTD  ?= -std=c++17
CXXOPT  ?= -O2 -g
CXXWARN ?= -Wall -Wextra -Wshadow -Wpointer-arith -Wwrite-strings \
	   -Wno-unused-parameter
ALLCXXFLAGS = ${CXXSTD} ${CXXOPT} ${CXXWARN} ${CXXFLAGS} ${EXTRA_CXXFLAGS}
CPPFLAGS += -DWAN6MON_VERSION=\"${VERSION}\"
LDFLAGS ?=

# Where is libpcap?  See tools/detect-pcap.sh.
PCAP_CPPFLAGS ?= `sh tools/detect-pcap.sh cflags`
PCAP_LIBS ?= `sh tools/detect-pcap.sh libs`

HDRS	 = src/asyncproc.h src/capture.h src/clock.h src/config.h \
	   src/dhcpv6.h src/log.h src/monitor.h src/netinfo.h \
	   src/recovery.h src/strutil.h
OBJS	 = ${BUILD}/main.o ${BUILD}/config.o ${BUILD}/log.o \
	   ${BUILD}/netinfo.o ${BUILD}/dhcpv6.o ${BUILD}/capture.o \
	   ${BUILD}/asyncproc.o ${BUILD}/recovery.o ${BUILD}/monitor.o

.PHONY: all check-pcap clean distclean install install-rc deinstall test \
	check strip help

all: check-pcap ${PROG}

check-pcap:
	@sh tools/detect-pcap.sh check

${PROG}: ${OBJS}
	${CXX} ${ALLCXXFLAGS} ${LDFLAGS} -o $@ ${OBJS} ${PCAP_LIBS}
	@echo "built ./${PROG} ${VERSION}"

${OBJS}: ${HDRS}

${BUILD}/main.o: src/main.cpp
	@mkdir -p ${BUILD}
	${CXX} ${ALLCXXFLAGS} ${CPPFLAGS} ${PCAP_CPPFLAGS} -c src/main.cpp -o $@

${BUILD}/config.o: src/config.cpp
	@mkdir -p ${BUILD}
	${CXX} ${ALLCXXFLAGS} ${CPPFLAGS} ${PCAP_CPPFLAGS} -c src/config.cpp -o $@

${BUILD}/log.o: src/log.cpp
	@mkdir -p ${BUILD}
	${CXX} ${ALLCXXFLAGS} ${CPPFLAGS} ${PCAP_CPPFLAGS} -c src/log.cpp -o $@

${BUILD}/netinfo.o: src/netinfo.cpp
	@mkdir -p ${BUILD}
	${CXX} ${ALLCXXFLAGS} ${CPPFLAGS} ${PCAP_CPPFLAGS} -c src/netinfo.cpp -o $@

${BUILD}/dhcpv6.o: src/dhcpv6.cpp
	@mkdir -p ${BUILD}
	${CXX} ${ALLCXXFLAGS} ${CPPFLAGS} ${PCAP_CPPFLAGS} -c src/dhcpv6.cpp -o $@

${BUILD}/capture.o: src/capture.cpp
	@mkdir -p ${BUILD}
	${CXX} ${ALLCXXFLAGS} ${CPPFLAGS} ${PCAP_CPPFLAGS} -c src/capture.cpp -o $@

${BUILD}/asyncproc.o: src/asyncproc.cpp
	@mkdir -p ${BUILD}
	${CXX} ${ALLCXXFLAGS} ${CPPFLAGS} ${PCAP_CPPFLAGS} -c src/asyncproc.cpp -o $@

${BUILD}/recovery.o: src/recovery.cpp
	@mkdir -p ${BUILD}
	${CXX} ${ALLCXXFLAGS} ${CPPFLAGS} ${PCAP_CPPFLAGS} -c src/recovery.cpp -o $@

${BUILD}/monitor.o: src/monitor.cpp
	@mkdir -p ${BUILD}
	${CXX} ${ALLCXXFLAGS} ${CPPFLAGS} ${PCAP_CPPFLAGS} -c src/monitor.cpp -o $@

# --- self tests -----------------------------------------------------------

tests/gen_fixtures: tests/gen_fixtures.cpp
	@mkdir -p tests/cases
	${CXX} ${CXXSTD} ${CXXWARN} ${CXXOPT} -o $@ tests/gen_fixtures.cpp

test check: ${PROG} tests/gen_fixtures
	@sh tests/run_tests.sh

strip: ${PROG}
	strip ${PROG}

# --- installation ---------------------------------------------------------

install: ${PROG} install-rc
	install -d -m 755 ${DESTDIR}${SBINDIR}
	install -m 755 ${PROG} ${DESTDIR}${SBINDIR}/${PROG}
	@echo "installed ${DESTDIR}${SBINDIR}/${PROG}"

install-rc:
	install -d -m 755 ${DESTDIR}${ETCDIR}
	install -m 644 ${PROG}.conf.sample ${DESTDIR}${ETCDIR}/${PROG}.conf.sample
	install -d -m 755 ${DESTDIR}${RCDIR}
	sed -e 's|@@SBINDIR@@|${SBINDIR}|g' files/wan6mon.rc > \
	    ${DESTDIR}${RCDIR}/${PROG}
	chmod 755 ${DESTDIR}${RCDIR}/${PROG}
	@echo "installed ${DESTDIR}${RCDIR}/${PROG}"
	@echo "installed ${DESTDIR}${ETCDIR}/${PROG}.conf.sample"
	@echo "next:  cp ${DESTDIR}${ETCDIR}/${PROG}.conf.sample ${DESTDIR}${ETCDIR}/${PROG}.conf"
	@echo "then:  sysrc ${PROG}_enable=YES && service ${PROG} start"

deinstall:
	rm -f ${DESTDIR}${SBINDIR}/${PROG}
	rm -f ${DESTDIR}${RCDIR}/${PROG}
	rm -f ${DESTDIR}${ETCDIR}/${PROG}.conf.sample
	@echo "removed ${PROG} (your ${PROG}.conf was kept)"

clean:
	rm -f ${PROG} ${OBJS} tests/gen_fixtures
	rm -rf ${BUILD}

distclean: clean
	rm -rf tests/cases tests/out

help:
	@sed -n '2,17p' Makefile
