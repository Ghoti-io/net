/*
 * SPDX-License-Identifier: LGPL-3.0-only
 *
 * Copyright (C) 2026 Corey Pennycuff
 *
 * This file is part of Ghoti.io Net.
 *
 * Ghoti.io Net is free software: you can redistribute it and/or modify it under
 * the terms of the GNU Lesser General Public License version 3 as published by
 * the Free Software Foundation.
 *
 * Ghoti.io Net is distributed in the hope that it will be useful, but WITHOUT
 * ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or FITNESS
 * FOR A PARTICULAR PURPOSE.  See the GNU Lesser General Public License for more
 * details.
 *
 * You should have received a copy of the GNU Lesser General Public License
 * along with this program.  If not, see <https://www.gnu.org/licenses/>.
 */

/**
 * @file
 *
 * The classes of the special-purpose addresses. Written by
 * tools/make-address-table.py from IANA's registries, of these SHA-256:
 *
 *   iana-ipv4-special-registry-1.csv
 *   eb6a86019369dfaa928ce6122a9ffa64a60478654ea3122efd146892695d955b
 *   iana-ipv6-special-registry-1.csv
 *   bf56772aef97fbf9b4a27c98b8511f2bb1ba96da4b9ccc12ab203a2496faba66
 *
 * The longest prefix comes first. Class 0 is a public address.
 */

static const SpecialBlock SPECIAL_V4[] = {
  // 0.0.0.0/32: This host on this network, RFC 1122
  {{0, 0, 0, 0}, 32, GNIO_ADDRESS_UNSPECIFIED},
  // 100.100.100.200/32: cloud metadata
  {{100, 100, 100, 200}, 32, GNIO_ADDRESS_METADATA},
  // 168.63.129.16/32: cloud metadata
  {{168, 63, 129, 16}, 32, GNIO_ADDRESS_METADATA},
  // 169.254.169.254/32: cloud metadata
  {{169, 254, 169, 254}, 32, GNIO_ADDRESS_METADATA},
  // 169.254.170.2/32: cloud metadata, for containers
  {{169, 254, 170, 2}, 32, GNIO_ADDRESS_METADATA},
  // 192.0.0.8/32: IPv4 dummy address, RFC 7600
  {{192, 0, 0, 8}, 32, GNIO_ADDRESS_RESERVED},
  // 192.0.0.9/32: Port Control Protocol Anycast, RFC 7723
  {{192, 0, 0, 9}, 32, GNIO_ADDRESS_RESERVED},
  // 192.0.0.10/32: Traversal Using Relays around NAT Anycast, RFC 8155
  {{192, 0, 0, 10}, 32, GNIO_ADDRESS_RESERVED},
  // 192.0.0.170/32: NAT64/DNS64 Discovery, RFC 8880, RFC 7050
  {{192, 0, 0, 170}, 32, GNIO_ADDRESS_RESERVED},
  // 192.0.0.171/32: NAT64/DNS64 Discovery, RFC 8880, RFC 7050
  {{192, 0, 0, 171}, 32, GNIO_ADDRESS_RESERVED},
  // 192.0.0.192/32: cloud metadata
  {{192, 0, 0, 192}, 32, GNIO_ADDRESS_METADATA},
  // 192.88.99.2/32: 6a44-relay anycast address, RFC 6751
  {{192, 88, 99, 2}, 32, GNIO_ADDRESS_RESERVED},
  // 255.255.255.255/32: Limited Broadcast, RFC 8190, RFC 919
  {{255, 255, 255, 255}, 32, GNIO_ADDRESS_MULTICAST},
  // 192.0.0.0/29: IPv4 Service Continuity Prefix, RFC 7335
  {{192, 0, 0, 0}, 29, GNIO_ADDRESS_RESERVED},
  // 192.0.0.0/24: IETF Protocol Assignments, RFC 6890
  {{192, 0, 0}, 24, GNIO_ADDRESS_RESERVED},
  // 192.0.2.0/24: Documentation (TEST-NET-1), RFC 5737
  {{192, 0, 2}, 24, GNIO_ADDRESS_RESERVED},
  // 192.31.196.0/24: AS112-v4, RFC 7535
  {{192, 31, 196}, 24, 0},
  // 192.52.193.0/24: AMT, RFC 7450
  {{192, 52, 193}, 24, 0},
  // 192.88.99.0/24: Deprecated (6to4 Relay Anycast), RFC 7526
  {{192, 88, 99}, 24, GNIO_ADDRESS_RESERVED},
  // 192.175.48.0/24: Direct Delegation AS112 Service, RFC 7534
  {{192, 175, 48}, 24, 0},
  // 198.51.100.0/24: Documentation (TEST-NET-2), RFC 5737
  {{198, 51, 100}, 24, GNIO_ADDRESS_RESERVED},
  // 203.0.113.0/24: Documentation (TEST-NET-3), RFC 5737
  {{203, 0, 113}, 24, GNIO_ADDRESS_RESERVED},
  // 169.254.0.0/16: Link Local, RFC 3927
  {{169, 254}, 16, GNIO_ADDRESS_LINK_LOCAL},
  // 192.168.0.0/16: Private-Use, RFC 1918
  {{192, 168}, 16, GNIO_ADDRESS_PRIVATE},
  // 198.18.0.0/15: Benchmarking, RFC 2544
  {{198, 18}, 15, GNIO_ADDRESS_RESERVED},
  // 172.16.0.0/12: Private-Use, RFC 1918
  {{172, 16}, 12, GNIO_ADDRESS_PRIVATE},
  // 100.64.0.0/10: Shared Address Space, RFC 6598
  {{100, 64}, 10, GNIO_ADDRESS_PRIVATE},
  // 0.0.0.0/8: This network, RFC 791
  {{0}, 8, GNIO_ADDRESS_UNSPECIFIED},
  // 10.0.0.0/8: Private-Use, RFC 1918
  {{10}, 8, GNIO_ADDRESS_PRIVATE},
  // 127.0.0.0/8: Loopback, RFC 1122
  {{127}, 8, GNIO_ADDRESS_LOOPBACK},
  // 224.0.0.0/4: Multicast, RFC 5771
  {{224}, 4, GNIO_ADDRESS_MULTICAST},
  // 240.0.0.0/4: Reserved, RFC 1112
  {{240}, 4, GNIO_ADDRESS_RESERVED},
};

static const SpecialBlock SPECIAL_V6[] = {
  // ::/128: Unspecified Address, RFC 4291
  {{0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
     0x00, 0x00, 0x00, 0x00}, 128, GNIO_ADDRESS_UNSPECIFIED},
  // ::1/128: Loopback Address, RFC 4291
  {{0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
     0x00, 0x00, 0x00, 0x01}, 128, GNIO_ADDRESS_LOOPBACK},
  // 2001:1::1/128: Port Control Protocol Anycast, RFC 7723
  {{0x20, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
     0x00, 0x00, 0x00, 0x01}, 128, GNIO_ADDRESS_RESERVED},
  // 2001:1::2/128: Traversal Using Relays around NAT Anycast, RFC 8155
  {{0x20, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
     0x00, 0x00, 0x00, 0x02}, 128, GNIO_ADDRESS_RESERVED},
  // 2001:1::3/128: DNS-SD Service Registration Protocol Anycast, RFC 9665
  {{0x20, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
     0x00, 0x00, 0x00, 0x03}, 128, GNIO_ADDRESS_RESERVED},
  // fd00:ec2::254/128: cloud metadata
  {{0xfd, 0x00, 0x0e, 0xc2, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
     0x00, 0x00, 0x02, 0x54}, 128, GNIO_ADDRESS_METADATA},
  // 100::/64: Discard-Only Address Block, RFC 6666
  {{0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}, 64, GNIO_ADDRESS_RESERVED},
  // 100:0:0:1::/64: Dummy IPv6 Prefix, RFC 9780
  {{0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01}, 64, GNIO_ADDRESS_RESERVED},
  // 64:ff9b:1::/48: IPv4-IPv6 Translat., RFC 8215
  {{0x00, 0x64, 0xff, 0x9b, 0x00, 0x01}, 48, GNIO_ADDRESS_PRIVATE},
  // 2001:2::/48: Benchmarking, RFC 5180
  {{0x20, 0x01, 0x00, 0x02, 0x00, 0x00}, 48, GNIO_ADDRESS_RESERVED},
  // 2001:4:112::/48: AS112-v6, RFC 7535
  {{0x20, 0x01, 0x00, 0x04, 0x01, 0x12}, 48, 0},
  // 2620:4f:8000::/48: Direct Delegation AS112 Service, RFC 7534
  {{0x26, 0x20, 0x00, 0x4f, 0x80, 0x00}, 48, 0},
  // 2001::/32: TEREDO, RFC 4380, RFC 8190
  {{0x20, 0x01, 0x00, 0x00}, 32, GNIO_ADDRESS_RESERVED},
  // 2001:3::/32: AMT, RFC 7450
  {{0x20, 0x01, 0x00, 0x03}, 32, 0},
  // 2001:db8::/32: Documentation, RFC 3849
  {{0x20, 0x01, 0x0d, 0xb8}, 32, GNIO_ADDRESS_RESERVED},
  // 2001:10::/28: Deprecated (previously ORCHID), RFC 4843
  {{0x20, 0x01, 0x00, 0x10}, 28, GNIO_ADDRESS_RESERVED},
  // 2001:20::/28: ORCHIDv2, RFC 7343
  {{0x20, 0x01, 0x00, 0x20}, 28, 0},
  // 2001:30::/28: Drone Remote ID Protocol Entity Tags (DETs) Prefix, RFC 9374
  {{0x20, 0x01, 0x00, 0x30}, 28, 0},
  // 2001::/23: IETF Protocol Assignments, RFC 2928
  {{0x20, 0x01, 0x00}, 23, GNIO_ADDRESS_RESERVED},
  // 3fff::/20: Documentation, RFC 9637
  {{0x3f, 0xff, 0x00}, 20, GNIO_ADDRESS_RESERVED},
  // 5f00::/16: Segment Routing (SRv6) SIDs, RFC 9602
  {{0x5f, 0x00}, 16, GNIO_ADDRESS_RESERVED},
  // fe80::/10: Link-Local Unicast, RFC 4291
  {{0xfe, 0x80}, 10, GNIO_ADDRESS_LINK_LOCAL},
  // fec0::/10: Site-local, deprecated, RFC 3879
  {{0xfe, 0xc0}, 10, GNIO_ADDRESS_PRIVATE},
  // ff00::/8: Multicast, RFC 4291
  {{0xff}, 8, GNIO_ADDRESS_MULTICAST},
  // fc00::/7: Unique-Local, RFC 4193, RFC 8190
  {{0xfc}, 7, GNIO_ADDRESS_PRIVATE},
};
