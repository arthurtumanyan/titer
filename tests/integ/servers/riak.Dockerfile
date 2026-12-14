# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Arthur Tumanyan
# Riak KV 2.2.3 for tests/integ/test_proxy_users_net.py, with the leveldb backend.
# Built by "make servers-images" as titer-test-riak:2.2.3.
FROM basho/riak-kv@sha256:4ea3b1178c4be2650086613a4ff4a6d702b52cf25415b233951ec0a32f3c4a8a
# The image's start script names the node riak@ADDRESS after the container's bridge address, which Docker
# may hand to another container while this one is stopped: started again on another address, under another
# node name, the node did not come up within the 15 s of riak start and the container exited. The node is
# riak@127.0.0.1 and its listeners are on every address, the same across restarts.
RUN sed -i -e 's/^storage_backend = bitcask$/storage_backend = leveldb/' /etc/riak/riak.conf \
 && sed -i -e 's/^nodename = riak@\$HOST$/nodename = riak@127.0.0.1/' \
      -e 's/^listener\.\(protobuf\|http\)\.internal = \$HOST:/listener.\1.internal = 0.0.0.0:/' \
      /etc/riak/prestart.d/00-update-riak-conf.sh \
 && grep -q '^storage_backend = leveldb$' /etc/riak/riak.conf \
 && grep -q '^nodename = riak@127.0.0.1$' /etc/riak/prestart.d/00-update-riak-conf.sh \
 && test "$(grep -c '^listener\..*\.internal = 0\.0\.0\.0:' /etc/riak/prestart.d/00-update-riak-conf.sh)" = 2
