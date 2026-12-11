#!/bin/sh
# SPDX-License-Identifier: LGPL-3.0-only
#
# Copyright (C) 2026 Corey Pennycuff
#
# This file is part of Ghoti.io Net.
#
# Ghoti.io Net is free software: you can redistribute it and/or modify it
# under the terms of the GNU Lesser General Public License version 3 as
# published by the Free Software Foundation.
#
# Make an OCSP response (RFC 6960) for tests/data/tls/client.der, signed by
# a responder the tests trust locally, in tests/data/tls/, with OpenSSL. It
# reads the certificates tools/make-tls-fixtures.sh made and needs no CA
# key: a locally trusted responder is trusted by its own certificate, not by
# the CA's signature on it.
#
#   responder.der        a self-signed P-256 certificate, "net test local
#                        responder", valid 2020-01-01 to 2049-12-31
#   client.ocsp          a successful response, signed by it, saying
#                        client.der is good; thisUpdate is the day this
#                        script ran, nextUpdate 36500 days later, and it
#                        carries no certificates
#
# OpenSSL sets thisUpdate to now, so a test reads the response at a Unix
# second after this script ran and before the certificates expire: the
# tests use 2400000000 (2046), so the file must be made again before then.
# Usage (from the library root, after make-tls-fixtures.sh):
#   tools/make-ocsp-fixture.sh

set -eu
out=tests/data/tls
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

openssl ecparam -name prime256v1 -genkey -noout -out "$work/responder.key"
openssl req -x509 -new -key "$work/responder.key" -sha256 \
  -subj "/CN=net test local responder" \
  -not_before 20200101000000Z -not_after 20491231235959Z \
  -addext 'basicConstraints=critical,CA:FALSE' \
  -addext 'keyUsage=critical,digitalSignature' \
  -addext 'extendedKeyUsage=OCSPSigning' \
  -out "$work/responder.pem"
openssl x509 -in "$work/responder.pem" -outform der -out "$out/responder.der"

# The status index: client.pem, valid (V), with no revocation date.
serial=$(openssl x509 -in "$out/client.pem" -noout -serial | sed 's/serial=//')
subject=$(openssl x509 -in "$out/client.pem" -noout -subject -nameopt compat \
  | sed 's/^subject=//')
printf 'V\t20491231235959Z\t\t%s\tunknown\t%s\n' "$serial" "$subject" \
  > "$work/index.txt"

openssl ocsp -issuer "$out/root.pem" -cert "$out/client.pem" -no_nonce \
  -reqout "$work/request.der"
openssl ocsp -index "$work/index.txt" -CA "$out/root.pem" \
  -rsigner "$work/responder.pem" -rkey "$work/responder.key" \
  -reqin "$work/request.der" -respout "$out/client.ocsp" \
  -ndays 36500 -resp_no_certs
openssl ocsp -respin "$out/client.ocsp" -resp_text -noverify | \
  grep -q 'Cert Status: good'
