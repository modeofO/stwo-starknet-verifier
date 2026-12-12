#!/usr/bin/env python3
"""Rewrite the Cairo circuit verifier's pinned constants for a Starknet L1 proof format.

The verifier in starkware-libs/proving (stwo_cairo_verifier/crates/circuit_air) hardcodes one
circuit layout: the FRI config, each component's log size, and the order of the preprocessed
columns. Upstream renders those sections for its own production circuit
(crates/circuit_params/tests/cairo_consts_test.rs). This script renders the same two sections
for the sizes of a Starknet L1 authorization-proof format instead.

The column order mirrors `layout_from_component_sizes` in crates/circuit_common: the
components' columns in a fixed insertion order, then the fixed lookup tables, stably sorted by
log size. A wrong order makes the verifier reject every proof, so a passing run checks it.

Usage: gen_consts.py <format> <path to circuit_air/src>
"""

import pathlib
import sys

BEGIN = "// === BEGIN GENERATED (see cairo_consts_test.rs; running it with FIX=1 regenerates) ==="
END = "// === END GENERATED ==="

# Starknet L1 commit 3de81e7, crates/starknet-pq-proof-verifier/src/{proof_config,proof_format}.rs.
# Sizes are log2 of the rows each component is padded to.
FORMATS = {
    "insecure-test": {
        "fri": dict(pow_bits=10, log_blowup_factor=1, log_last_layer_degree_bound=0,
                    n_queries=4, fold_step=4),
        "sizes": dict(eq=14, qm31_ops=18, triple_xor=17, m31_to_u32=15, blake_g_gate=19),
    },
    "standard": {
        "fri": dict(pow_bits=27, log_blowup_factor=1, log_last_layer_degree_bound=0,
                    n_queries=153, fold_step=4),
        "sizes": dict(eq=17, qm31_ops=22, triple_xor=20, m31_to_u32=20, blake_g_gate=23),
    },
}

# (column id, Cairo index constant, owning PerComponent field), in insertion order.
COMPONENT_COLUMNS = {
    "eq": [("eq_in0_address", "EQ_IN0_ADDRESS"), ("eq_in1_address", "EQ_IN1_ADDRESS")],
    "qm31_ops": [
        ("qm31_ops_add_flag", "ADD_FLAG"), ("qm31_ops_sub_flag", "SUB_FLAG"),
        ("qm31_ops_mul_flag", "MUL_FLAG"), ("qm31_ops_pointwise_mul_flag", "POINTWISE_MUL_FLAG"),
        ("qm31_ops_in0_address", "OP_0_ADDR"), ("qm31_ops_in1_address", "OP_1_ADDR"),
        ("qm31_ops_out_address", "DST_ADDR"), ("qm31_ops_mults", "QM_31_OPS_MULTIPLICITY"),
    ],
    "triple_xor": [
        ("triple_xor_input_addr_0", "TRIPLE_XOR_INPUT_ADDR_0"),
        ("triple_xor_input_addr_1", "TRIPLE_XOR_INPUT_ADDR_1"),
        ("triple_xor_input_addr_2", "TRIPLE_XOR_INPUT_ADDR_2"),
        ("triple_xor_output_addr", "TRIPLE_XOR_OUTPUT_ADDR"),
        ("triple_xor_multiplicity", "TRIPLE_XOR_MULTIPLICITY"),
    ],
    "m31_to_u32": [
        ("m31_to_u32_input_addr", "M_31_TO_U_32_INPUT_ADDR"),
        ("m31_to_u32_output_addr", "M_31_TO_U_32_OUTPUT_ADDR"),
        ("m31_to_u32_multiplicity", "M_31_TO_U_32_MULTIPLICITY"),
    ],
    "blake_g_gate": [
        ("blake_g_gate_input_addr_a", "BLAKE_G_GATE_INPUT_ADDR_A"),
        ("blake_g_gate_input_addr_b", "BLAKE_G_GATE_INPUT_ADDR_B"),
        ("blake_g_gate_input_addr_c", "BLAKE_G_GATE_INPUT_ADDR_C"),
        ("blake_g_gate_input_addr_d", "BLAKE_G_GATE_INPUT_ADDR_D"),
        ("blake_g_gate_input_addr_f0", "BLAKE_G_GATE_INPUT_ADDR_F_0"),
        ("blake_g_gate_input_addr_f1", "BLAKE_G_GATE_INPUT_ADDR_F_1"),
        ("blake_g_gate_output_addr_a", "BLAKE_G_GATE_OUTPUT_ADDR_A"),
        ("blake_g_gate_output_addr_b", "BLAKE_G_GATE_OUTPUT_ADDR_B"),
        ("blake_g_gate_output_addr_c", "BLAKE_G_GATE_OUTPUT_ADDR_C"),
        ("blake_g_gate_output_addr_d", "BLAKE_G_GATE_OUTPUT_ADDR_D"),
        ("blake_g_gate_multiplicity", "BLAKE_G_GATE_MULTIPLICITY"),
    ],
}
# Rust component name -> Cairo PerComponent field.
CAIRO_FIELD = {"eq": "eq", "qm31_ops": "qm31_ops", "triple_xor": "triple_xor",
               "m31_to_u32": "m_31_to_u_32", "blake_g_gate": "blake_g_gate"}
# Fixed lookup tables: the sequence column, then the xor tables by bit width. The Cairo field
# names are upstream's legacy ones (the 10-bit table belongs to `verify_bitwise_xor_12`).
FIXED = [("seq_16", "SEQ_16", "range_check_16", 16)] + [
    (f"bitwise_xor_{bits}_{i}", f"BITWISE_XOR_{bits}_{i}",
     "verify_bitwise_xor_12" if bits == 10 else f"verify_bitwise_xor_{bits}", 2 * bits)
    for bits in (4, 7, 8, 9, 10) for i in range(3)
]


def layout(sizes):
    """(id, const name, Cairo field, log size) per column, in commitment order."""
    entries = []
    for component in ("eq", "qm31_ops", "triple_xor", "m31_to_u32", "blake_g_gate"):
        for column_id, const in COMPONENT_COLUMNS[component]:
            entries.append((column_id, const, CAIRO_FIELD[component], sizes[component]))
    entries.extend(FIXED)
    return sorted(entries, key=lambda entry: entry[3])  # stable, as upstream


def render_consts(fri, sizes):
    columns = layout(sizes)
    fixed = {field: log for _, _, field, log in FIXED}
    lines = [BEGIN, "", "/// Expected FRI config of the proof (a Starknet L1 authorization-proof format).",
             "pub fn circuit_fri_config() -> FriConfig {", "    FriConfig {"]
    for key in ("pow_bits", "log_blowup_factor", "log_last_layer_degree_bound", "n_queries",
                "fold_step"):
        lines.append(f"        {key}: {fri[key]},")
    lines += ["    }", "}", "", "/// Each component's log size.",
              "pub const COMPONENT_LOG_SIZES: PerComponent<u32> = PerComponent {",
              f"    eq: {sizes['eq']},", f"    qm31_ops: {sizes['qm31_ops']},",
              f"    triple_xor: {sizes['triple_xor']},", f"    m_31_to_u_32: {sizes['m31_to_u32']},",
              f"    blake_g_gate: {sizes['blake_g_gate']},"]
    for field in ("verify_bitwise_xor_8", "verify_bitwise_xor_12", "verify_bitwise_xor_4",
                  "verify_bitwise_xor_7", "verify_bitwise_xor_9", "range_check_16"):
        lines.append(f"    {field}: {fixed[field]},")
    lines += ["};", "", "/// Per-column log sizes of the preprocessed trace, in commitment order.",
              f"pub const PREPROCESSED_COLUMN_LOG_SIZES: [u32; {len(columns)}] = ["]
    for index, (column_id, _, field, _) in enumerate(columns):
        sep = "" if index + 1 == len(columns) else ","
        lines.append(f"    COMPONENT_LOG_SIZES.{field}{sep} // {column_id}")
    lines += ["];", "", END]
    return "\n".join(lines)


def render_columns(sizes):
    columns = layout(sizes)
    lines = [BEGIN, "", f"pub const NUM_PREPROCESSED_COLUMNS: u32 = {len(columns)};", ""]
    for index, (_, const, _, _) in enumerate(columns):
        lines.append(f"pub const {const}_IDX: PreprocessedColumnIdx = {index};")
    lines += ["", END]
    return "\n".join(lines)


def replace_section(path, rendered):
    text = path.read_text()
    begin, end = text.index(BEGIN), text.index(END) + len(END)
    path.write_text(text[:begin] + rendered + text[end:])


def main():
    if len(sys.argv) != 3 or sys.argv[1] not in FORMATS:
        sys.exit(f"usage: gen_consts.py <{'|'.join(FORMATS)}> <circuit_air/src>")
    fmt, src = FORMATS[sys.argv[1]], pathlib.Path(sys.argv[2])
    replace_section(src / "multiverifier_consts.cairo", render_consts(fmt["fri"], fmt["sizes"]))
    replace_section(src / "preprocessed_columns.cairo", render_columns(fmt["sizes"]))
    print(f"wrote {sys.argv[1]} constants into {src}")


if __name__ == "__main__":
    main()
