#!/bin/sh
set -eu

python3 -V
python3 -m pip install -r requirements.txt
if [ -n "${GITHUB_ACTIONS:-}" ]; then
    export TQDM_DISABLE=1
fi

python3 -W error -m unittest -v common get_browsec_github get_browser_extension \
    prepare_final_lists.TestPrepareFinalLists resolver.TestResolverOffline test_update
if ! python3 -W error -m unittest -v prepare_final_lists.TestLiveDNS resolver.TestResolver; then
    echo "::warning::Live DNS tests failed. Check the resolver and network filters."
fi

exec python3 -u update.py
