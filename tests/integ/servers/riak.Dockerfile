# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Arthur Tumanyan
# Riak KV 2.2.3 for tests/integ/test_proxy_users_net.py, with the leveldb backend.
# Built by "make servers-images" as titer-test-riak:2.2.3.
FROM basho/riak-kv@sha256:4ea3b1178c4be2650086613a4ff4a6d702b52cf25415b233951ec0a32f3c4a8a
RUN sed -i -e 's/^storage_backend = bitcask$/storage_backend = leveldb/' /etc/riak/riak.conf \
 && grep -q '^storage_backend = leveldb$' /etc/riak/riak.conf
