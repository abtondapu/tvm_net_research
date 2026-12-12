#ifndef ALKALI_NFCHAIN_LINEAR_BUFFER_H
#define ALKALI_NFCHAIN_LINEAR_BUFFER_H

#include "ep2/dialect/Dialect.h"
#include "llvm/ADT/STLExtras.h"
#include "llvm/ADT/STLFunctionalExtras.h"
#include "mlir/IR/BuiltinTypes.h"

namespace nfchain {
using namespace mlir;

// erasing buffer versions is safe only if operations advance a single cursor
// and hand off the final version. Check this before legacy graph normalization
inline ep2::StructType linearBufferEvent(ep2::FuncOp function,
                                        llvm::function_ref<bool(StringRef)> readsPayload) {
  if (!function.getBody().hasOneBlock()) return {};
  auto &block = function.getBody().front();
  Value live, event;
  for (Value argument : block.getArguments()) {
    if (!isa<ep2::BufferType>(argument.getType())) continue;
    if (live) return {};
    live = argument;
  }
  if (!live) return {};
  bool returned = false;
  for (auto &op : block) {
    if (op.getNumRegions()) return {};
    if (isa<ep2::ReturnOp>(op)) {
      if (returned || !event || op.getNumOperands() != 1 || op.getOperand(0) != event)
        return {};
      returned = true;
      continue;
    }
    unsigned buffers = 0, results = 0;
    for (Value operand : op.getOperands()) {
      if (!isa<ep2::BufferType>(operand.getType())) continue;
      if (operand != live || ++buffers != 1) return {};
    }
    for (Value result : op.getResults())
      results += isa<ep2::BufferType>(result.getType());
    auto init = dyn_cast<ep2::InitOp>(op);
    auto eventType = init ? dyn_cast<ep2::StructType>(init.getResult().getType()) : ep2::StructType{};
    // the legacy canonicalizer lowers every event initializer in a nonfinal
    // stage. Even an unused buffer-free event can become another dispatch
    if (eventType && eventType.getIsEvent() && (!buffers || event))
      return {};
    if (!buffers && !results) continue;
    if (buffers != 1) return {};
    if (isa<ep2::ExtractValueOp, ep2::EmitValueOp>(op)) {
      if (results != 1 || !isa<ep2::BufferType>(op.getResult(0).getType()))
        return {};
      live = op.getResult(0);
    } else if (auto call = dyn_cast<ep2::CallOp>(op)) {
      if (results || !readsPayload(call.getCallee()) ||
          call.getInputs().size() != 1 || !call.getResult().getType().isInteger(32))
        return {};
    } else if (init) {
      if (results || !eventType || !eventType.getIsEvent() || !init.getResult().hasOneUse() ||
          !llvm::equal(eventType.getElementTypes(), init->getOperandTypes()))
        return {};
      event = init.getResult();
      live = {};
    } else {
      return {};
    }
  }
  return returned ? mlir::cast<ep2::StructType>(event.getType()) : ep2::StructType{};
}

} // namespace nfchain

#endif
