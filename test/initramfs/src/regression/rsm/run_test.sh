#!/bin/sh

# SPDX-License-Identifier: MPL-2.0

set -e

echo "rsm: starting rsm_test"
./rsm_test
echo "rsm: rsm_test exited 0"
echo "rsm: starting rsm_bench"
./rsm_bench
