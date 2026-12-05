#!/bin/sh
if ! getent passwd snowy >/dev/null 2>&1; then
	nologin=/usr/sbin/nologin
	if [ ! -x "$nologin" ]; then
		nologin=/sbin/nologin
	fi
	if [ ! -x "$nologin" ]; then
		nologin=/bin/false
	fi

	if command -v useradd >/dev/null 2>&1; then
		useradd --system --user-group --home-dir /var/lib/snowy --shell "$nologin" snowy
	elif command -v adduser >/dev/null 2>&1 && command -v addgroup >/dev/null 2>&1; then
		addgroup -S snowy 2>/dev/null || true
		adduser -S -D -H -h /var/lib/snowy -s "$nologin" -G snowy snowy
	fi
fi
