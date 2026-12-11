#!/bin/sh
#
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
# Make the certificates and keys the TLS tests and the example serve, in
# tests/data/tls/, with OpenSSL 3.4 or later (for -not_before/-not_after).
# Every key is P-256 and every certificate is valid 2020-01-01 to
# 2049-12-31, so the files may be made again at any date and nothing else
# changes. The tests read no byte of them as a constant.
#
#   root.der                  a self-signed CA, "net test root"
#   toy.der, toy.pkcs8        a server leaf naming toy.test and *.toy.test
#   other.der, other.pkcs8    a server leaf naming other.test
#   plain.der, plain.pkcs8    a server leaf naming plain.test and 127.0.0.1,
#                             served as an identity with no names
#   client.der, client.pkcs8  a client leaf (clientAuth) whose certificate
#                             names an OCSP responder and a CRL distribution
#                             point, so that a revocation check of it has
#                             something to fetch
#   root.crl                  the root's CRL, DER, revoking nothing, valid
#                             over the same years: an answer that settles a
#                             revocation check of the client leaf
#   *.pem                     the same certificates and keys as PEM, for
#                             the example program and the interop peers
# tools/make-ocsp-fixture.sh adds responder.der and client.ocsp, from these;
# run it again after this script.
#
# Usage (from the library root): tools/make-tls-fixtures.sh

set -eu
out=tests/data/tls
mkdir -p "$out"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
nb=20200101000000Z
na=20491231235959Z

openssl ecparam -name prime256v1 -genkey -noout -out "$work/root.key"
openssl req -x509 -new -key "$work/root.key" -sha256 -subj "/CN=net test root" \
  -set_serial 1 -not_before $nb -not_after $na \
  -addext "basicConstraints=critical,CA:TRUE" \
  -addext "keyUsage=critical,keyCertSign,cRLSign" -out "$work/root.pem"

leaf() { # name serial ext...
  name=$1 serial=$2
  shift 2
  openssl ecparam -name prime256v1 -genkey -noout -out "$work/$name.key"
  openssl req -new -key "$work/$name.key" -subj "/CN=$name test" -out "$work/$name.csr"
  : > "$work/$name.cnf"
  for e in "$@"; do printf '%s\n' "$e" >> "$work/$name.cnf"; done
  openssl x509 -req -in "$work/$name.csr" -CA "$work/root.pem" -CAkey "$work/root.key" \
    -sha256 -set_serial "$serial" -not_before $nb -not_after $na \
    -extfile "$work/$name.cnf" -out "$work/$name.pem"
  openssl x509 -in "$work/$name.pem" -outform der -out "$out/$name.der"
  openssl pkcs8 -topk8 -nocrypt -in "$work/$name.key" -outform der -out "$out/$name.pkcs8"
  cp "$work/$name.pem" "$out/$name.pem"
  openssl pkcs8 -topk8 -nocrypt -in "$work/$name.key" -out "$out/$name.key.pem"
}

server_ext='basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth'
leaf toy 16 "$server_ext" 'subjectAltName=DNS:toy.test,DNS:*.toy.test'
leaf other 17 "$server_ext" 'subjectAltName=DNS:other.test'
leaf plain 18 "$server_ext" 'subjectAltName=DNS:plain.test,IP:127.0.0.1'
leaf client 19 'basicConstraints=critical,CA:FALSE' \
  'keyUsage=critical,digitalSignature' 'extendedKeyUsage=clientAuth' \
  'authorityInfoAccess=OCSP;URI:http://ocsp.toy.test/' \
  'crlDistributionPoints=URI:http://crl.toy.test/root.crl'

# An empty CRL from the root. `openssl ca` wants a database and a CRL number
# even for that; its lastUpdate and nextUpdate are set as the certificates'
# dates are, so the file does not depend on the day it was made.
: > "$work/index.txt"
echo 01 > "$work/crlnumber"
cat > "$work/ca.cnf" <<EOF_CA
[ca]
default_ca = root
[root]
database = $work/index.txt
crlnumber = $work/crlnumber
certificate = $work/root.pem
private_key = $work/root.key
default_md = sha256
EOF_CA
openssl ca -batch -config "$work/ca.cnf" -gencrl \
  -crl_lastupdate $nb -crl_nextupdate $na -out "$work/root.crl.pem"
openssl crl -in "$work/root.crl.pem" -outform der -out "$out/root.crl"

openssl x509 -in "$work/root.pem" -outform der -out "$out/root.der"
cp "$work/root.pem" "$out/root.pem"
openssl version > "$out/OPENSSL"
