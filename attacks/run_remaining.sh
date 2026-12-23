#!/usr/bin/env bash
# Runs S4, S5 and S6 back to back: attack, prove, revert -- one confirmation instead of three.
# S5 makes no changes, so it has no revert step.
#
# This is sequential, not parallel: each scenario finishes (including its revert) before the next
# starts, so the account is never in more than one escalated state at a time, and the log is a
# single readable stream instead of three interleaved ones.
set -uo pipefail  # deliberately not -e: one scenario failing should not stop the others
cd "$(dirname "$0")/.."

echo "This runs three scenarios against YOUR lab account, one after another:"
echo "  S4: attach AdministratorAccess to lab-s4-start, then detach it"
echo "  S5: walk lab-s5-start -> lab-s5-mid -> lab-s5-admin (read-only, no changes)"
echo "  S6: create an access key for lab-s6-admin, then delete it"
echo
read -r -p "Continue? [y/N] " ans
[[ "$ans" == "y" || "$ans" == "Y" ]] || { echo "aborted"; exit 1; }
export AUTO_YES=1

echo
echo "########## S4: attach-to-self ##########"
attacks/s4_attach_admin_policy.sh
echo "--- S4 revert ---"
attacks/revert_detach_policy.sh lab-s4-start arn:aws:iam::aws:policy/AdministratorAccess

echo
echo "########## S5: two-hop chain ##########"
attacks/s5_role_chain.sh

echo
echo "########## S6: create-access-key ##########"
attacks/s6_create_access_key.sh
echo "--- S6 revert ---"
attacks/revert_delete_access_keys.sh lab-s6-admin

echo
echo "########## DONE ##########"
echo "Paste this entire output back (from '########## S4' down) so the ground truth can be"
echo "updated for S4, S5 and S6 together."
