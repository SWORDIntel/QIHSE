#!/usr/bin/env python3
"""Generate the disposable, offline ONNX model used by AIMEM integration tests.

The model is intentionally a constant rank-3 hidden-state producer: it exercises
model installation, fingerprinting, pooling, and projection plumbing without
shipping production data or downloading a language model.  It is not a semantic
embedder and must never be used outside tests.
"""
import argparse
from pathlib import Path

import numpy as np
import onnx
from onnx import TensorProto, helper, numpy_helper


def build(output: Path) -> None:
    output.mkdir(parents=True, exist_ok=True)
    batch = helper.make_tensor_value_info("input_ids", TensorProto.INT64, [None, None])
    mask = helper.make_tensor_value_info("attention_mask", TensorProto.INT64, [None, None])
    types = helper.make_tensor_value_info("token_type_ids", TensorProto.INT64, [None, None])
    hidden = helper.make_tensor_value_info("last_hidden_state", TensorProto.FLOAT, [None, None, 384])
    shape = helper.make_node("Shape", ["input_ids"], ["input_shape"])
    batch_index = helper.make_node("Constant", [], ["batch_index"],
                                   value=numpy_helper.from_array(np.array(0, dtype=np.int64)))
    seq_index = helper.make_node("Constant", [], ["seq_index"],
                                 value=numpy_helper.from_array(np.array(1, dtype=np.int64)))
    dim = helper.make_node("Constant", [], ["dim"],
                           value=numpy_helper.from_array(np.array([384], dtype=np.int64)))
    axes = helper.make_node("Constant", [], ["axes"],
                            value=numpy_helper.from_array(np.array([0], dtype=np.int64)))
    get_batch = helper.make_node("Gather", ["input_shape", "batch_index"], ["batch_scalar"], axis=0)
    get_seq = helper.make_node("Gather", ["input_shape", "seq_index"], ["seq_scalar"], axis=0)
    unsqueeze_batch = helper.make_node("Unsqueeze", ["batch_scalar", "axes"], ["batch"])
    unsqueeze_seq = helper.make_node("Unsqueeze", ["seq_scalar", "axes"], ["seq"])
    output_shape = helper.make_node("Concat", ["batch", "seq", "dim"], ["output_shape"], axis=0)
    one = numpy_helper.from_array(np.array([1.0], dtype=np.float32), name="one")
    fill = helper.make_node("ConstantOfShape", ["output_shape"], ["last_hidden_state"], value=one)
    graph = helper.make_graph(
        [shape, batch_index, seq_index, dim, axes, get_batch, get_seq,
         unsqueeze_batch, unsqueeze_seq, output_shape, fill],
        "qihse_aimem_test_constant_embedder", [batch, mask, types], [hidden])
    model = helper.make_model(graph, producer_name="qihse-aimem-test",
                              opset_imports=[helper.make_opsetid("", 13)])
    model.ir_version = 8
    onnx.checker.check_model(model)
    onnx.save(model, output / "model.onnx")
    (output / "vocab.txt").write_text("[PAD]\n[UNK]\n[CLS]\n[SEP]\n", encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path, help="disposable model directory")
    args = parser.parse_args()
    try:
        build(args.output)
    except ImportError as exc:
        raise SystemExit("AIMEM test model prerequisite missing: install python3 onnx and numpy") from exc
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
