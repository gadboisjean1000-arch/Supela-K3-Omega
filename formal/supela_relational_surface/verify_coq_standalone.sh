#!/usr/bin/env bash
# Jalon 1 — Standalone fail-closed mechanical verification of relational_cocycle.v
# Runs on ubuntu-24.04 (coq + libcoq-stdlib): zero Admitted / Axiom / Parameter / Conjecture.
set -euo pipefail

SPEC="formal/supela_relational_surface/relational_cocycle.v"

if python3 -c '
import pathlib, re, sys
text = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
stripped = re.sub(r"\(\*.*?\*\)", "", text, flags=re.DOTALL)
hits = re.findall(r"\b(?:Admitted|admit)\.|^\s*(?:Axiom|Parameter|Parameters|Conjecture)\b", stripped, flags=re.MULTILINE)
sys.exit(1 if hits else 0)
' "${SPEC}"; then
  :
else
  echo "FAIL_CLOSED: forbidden unproven clause detected in ${SPEC}" >&2
  exit 1
fi

tmp_dir="$(mktemp -d)"
trap 'rm -rf "${tmp_dir}"' EXIT
cp "${SPEC}" "${tmp_dir}/relational_cocycle.v"

coqc -Q "${tmp_dir}" SupelaRelFormal "${tmp_dir}/relational_cocycle.v"
test -s "${tmp_dir}/relational_cocycle.vo"
coqchk -silent -Q "${tmp_dir}" SupelaRelFormal SupelaRelFormal.relational_cocycle

cat <<'EOF' > "${tmp_dir}/check_assumptions.v"
From SupelaRelFormal Require Import relational_cocycle.
Print Assumptions holonomy_zero_from_potential.
Print Assumptions potential_from_zero_holonomy.
Print Assumptions zero_potential_unique.
Print Assumptions nonzero_holonomy_forbids_potential.
Print Assumptions cycle_affinity_antisymmetric.
Print Assumptions monotone_clock_preserves_order.
Print Assumptions zero_fixed_point_iter_nogo.
Print Assumptions equivariance_iter.
Print Assumptions perm_invariant_energy_preservation.
Print Assumptions lorentz_interval_invariant.
Print Assumptions timelike_causal_order_preserved_lorentz.
EOF

assumptions_out="$(coqc -Q "${tmp_dir}" SupelaRelFormal "${tmp_dir}/check_assumptions.v")"
printf '%s\n' "${assumptions_out}"
closed_count="$(printf '%s\n' "${assumptions_out}" | grep -c '^Closed under the global context$' || true)"
if [ "${closed_count}" != "11" ]; then
  echo "FAIL_CLOSED: expected 11 closed theorems, observed ${closed_count}" >&2
  exit 1
fi

sha256sum "${SPEC}" "${tmp_dir}/relational_cocycle.vo"
echo "PASS: Jalon 1 Coq mechanical verification completed (11/11 closed theorems)."
