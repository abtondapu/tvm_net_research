// bounded typed facts for the admitted straight-line NFChain modules
// host admission pins exact source bytes. This is not a general legality pass
#include "ep2/dialect/Dialect.h"
#include "ep2/dialect/Passes.h"
#include "mlir/IR/BuiltinOps.h"
#include "mlir/IR/MLIRContext.h"
#include "mlir/IR/Verifier.h"
#include "mlir/Parser/Parser.h"
#include "mlir/Pass/AnalysisManager.h"
#include "llvm/ADT/DenseMap.h"
#include "llvm/Support/JSON.h"
#include "llvm/Support/raw_ostream.h"

using namespace mlir;
namespace json = llvm::json;

static int reject(llvm::StringRef reason) {
  llvm::errs() << "NFChain descriptor failed with " << reason << '\n';
  return 2;
}

template <typename T> static std::string printed(T value) {
  std::string text;
  llvm::raw_string_ostream stream(text);
  stream << value;
  return text;
}

static json::Object typeInfo(Type type) {
  json::Object result{{"mlir", printed(type)}};
  if (auto integer = dyn_cast<IntegerType>(type)) {
    result["kind"] = "integer";
    result["bits"] = integer.getWidth();
  } else if (auto record = dyn_cast<ep2::StructType>(type)) {
    result["kind"] = "struct";
    result["name"] = record.getName().str();
    result["event"] = record.getIsEvent();
    json::Array fields;
    for (auto field : record.getElementTypes()) fields.push_back(typeInfo(field));
    result["fields"] = std::move(fields);
  } else if (auto table = dyn_cast<ep2::TableType>(type)) {
    result["kind"] = "table";
    result["capacity"] = table.getSize();
    result["key_type"] = typeInfo(table.getKeyType());
    result["value_type"] = typeInfo(table.getValueType());
  } else if (isa<ep2::BufferType>(type)) {
    result["kind"] = "buffer";
  } else if (isa<ep2::AtomType>(type)) {
    result["kind"] = "atom";
  } else {
    result["kind"] = "other";
  }
  return result;
}

static json::Array types(TypeRange values) {
  json::Array result;
  for (auto type : values) result.push_back(typeInfo(type));
  return result;
}

static int recordBits(Type type) {
  if (auto integer = dyn_cast<IntegerType>(type)) return integer.getWidth();
  auto record = dyn_cast<ep2::StructType>(type);
  if (!record || record.getIsEvent()) return -1;
  int total = 0;
  for (auto field : record.getElementTypes()) {
    int bits = recordBits(field);
    if (bits <= 0 || total > 65536 - bits) return -1;
    total += bits;
  }
  return total;
}

static StringRef payloadReadExtent(StringRef callee) {
  if (callee == "nfchain_payload_signature") return "to-frame-end";
  if (callee == "nfchain_payload_signature_header") return "to-payload-midpoint";
  if (callee == "nfchain_payload_signature_body") return "payload-midpoint-to-frame-end";
  return {};
}

static bool supported(Operation &op) {
  if (auto call = dyn_cast<ep2::CallOp>(op))
    return !payloadReadExtent(call.getCallee()).empty() && call.getInputs().size() == 1 &&
           isa<BlockArgument>(call.getInputs().front()) &&
           isa<ep2::BufferType>(call.getInputs().front().getType()) &&
           call.getResult().getType().isInteger(32);
  return isa<ep2::ConstantOp, ep2::ExtractOp, ep2::ExtractOffsetOp, ep2::EmitOp,
             ep2::StructAccessOp, ep2::StructUpdateOp, ep2::BitCastOp,
             ep2::AddOp, ep2::SubOp, ep2::GlobalImportOp, ep2::LookupOp,
             ep2::UpdateOp, ep2::InitOp, ep2::ReturnOp, ep2::TerminateOp>(op);
}

int main(int argc, char **argv) {
  if (argc != 2) return reject("Run nfchain-describe with INPUT.mlir");
  MLIRContext context;
  context.loadDialect<ep2::EP2Dialect>();
  auto module = parseSourceFile<ModuleOp>(argv[1], &context);
  if (!module || failed(verify(*module))) return reject("invalid EP2 module");

  unsigned handlerCount = 0, globalCount = 0;
  for (auto &op : module->getBody()->getOperations()) {
    if (isa<ep2::GlobalOp>(op)) { ++globalCount; continue; }
    auto function = dyn_cast<ep2::FuncOp>(op);
    if (!function) return reject("expected only top-level EP2 globals and functions");
    if (function.isExtern() || function.isController()) continue;
    if (!function.isHandler() || !function.getBody().hasOneBlock())
      return reject("expected straight-line handlers");
    ++handlerCount;
    auto &block = function.getBody().front();
    llvm::DenseMap<Operation *, unsigned> positions;
    unsigned position = 0, returns = 0;
    for (auto &operation : block) {
      if (!supported(operation) || operation.getNumRegions())
        return reject("unsupported handler operation");
      for (Value operand : operation.getOperands()) {
        if (auto argument = dyn_cast<BlockArgument>(operand)) {
          if (argument.getOwner() != &block) return reject("foreign block argument");
        } else if (!positions.count(operand.getDefiningOp())) {
          return reject("operand does not refer to an earlier local operation");
        }
      }
      positions[&operation] = position++;
      if (isa<ep2::ReturnOp>(operation)) ++returns;
      if (auto extract = dyn_cast<ep2::ExtractOp>(operation))
        if (recordBits(extract.getType()) <= 0) return reject("unsupported extracted record type");
      if (auto read = dyn_cast<ep2::ExtractOffsetOp>(operation)) {
        auto offset = read.getOffsetAttr().getInt();
        if (!read.getType().isInteger(8) || offset < 0 || offset % 8 ||
            !isa<BlockArgument>(read.getBuffer()))
          return reject("absolute packet reads require a byte result, a byte-aligned offset and a packet argument");
      }
      if (auto emit = dyn_cast<ep2::EmitOp>(operation))
        if (recordBits(emit.getValue().getType()) <= 0) return reject("unsupported emitted record type");
      Value table;
      if (auto lookup = dyn_cast<ep2::LookupOp>(operation)) table = lookup.getTable();
      if (auto update = dyn_cast<ep2::UpdateOp>(operation)) table = update.getTable();
      if (table && !table.getDefiningOp<ep2::GlobalImportOp>())
        return reject("table access must use an explicit global import");
    }
    if (returns != 1) return reject("expected one outgoing event per handler");
  }
  if (globalCount != 9 || handlerCount < 1 || handlerCount > 3)
    return reject("expected nine globals and one to three NFChain handlers");

  ModuleAnalysisManager manager(module->getOperation(), nullptr);
  AnalysisManager analyses = manager;
  auto &dependencies = analyses.getAnalysis<ep2::HandlerDependencyAnalysis>();
  if (dependencies.subGraphsOrder.size() != 1)
    return reject("expected one handler dependency component");
  llvm::SmallVector<ep2::FuncOp> order;
  for (auto function : dependencies.subGraphsOrder.front())
    if (function.isHandler() && !function.isExtern()) order.push_back(function);
  if (order.size() != handlerCount) return reject("dependency order omitted a handler");
  for (unsigned index = 0; index < order.size(); ++index) {
    std::string event = index ? "NET_RECV_" + std::to_string(index) : "NET_RECV";
    auto attribute = order[index]->getAttrOfType<StringAttr>("event");
    if (!attribute || attribute.getValue() != event)
      return reject("handler dependency order differs from ingress stage order");
  }
  auto &buffers = analyses.getAnalysis<ep2::BufferAnalysis>();
  json::Array globals, stages;
  for (auto global : module->getOps<ep2::GlobalOp>())
    globals.push_back(json::Object{{"name", global.getName().str()},
                                   {"type", typeInfo(global.getResult().getType())}});

  for (auto function : order) {
    auto &block = function.getBody().front();
    llvm::DenseMap<Operation *, unsigned> ids;
    unsigned index = 0;
    for (auto &operation : block) ids[&operation] = index++;
    auto reference = [&](Value value) -> json::Object {
      if (auto argument = dyn_cast<BlockArgument>(value))
        return json::Object{{"arg", argument.getArgNumber()}};
      auto result = cast<OpResult>(value);
      return json::Object{{"op", ids.at(result.getOwner())}, {"result", result.getResultNumber()}};
    };
    json::Array workers, operations, successors;
    if (auto instances = function->getAttrOfType<ArrayAttr>("instances")) {
      for (auto instance : instances) {
        auto name = dyn_cast<StringAttr>(instance);
        if (!name) return reject("worker instances must be names");
        workers.push_back(name.getValue().str());
      }
    }
    for (auto &operation : block) {
      json::Array operands;
      for (Value value : operation.getOperands()) operands.push_back(reference(value));
      json::Object attributes;
      for (auto attribute : operation.getAttrs())
        attributes[attribute.getName().str()] = printed(attribute.getValue());
      json::Object row{{"id", ids[&operation]}, {"name", operation.getName().getStringRef().str()},
                       {"operands", std::move(operands)}, {"results", types(operation.getResultTypes())},
                       {"attributes", std::move(attributes)},
                       {"is_terminator", operation.hasTrait<OpTrait::IsTerminator>()},
                       {"event_dispatch", isa<ep2::ReturnOp>(operation)}};
      if (auto access = dyn_cast<ep2::StructAccessOp>(operation)) row["field_index"] = access.getIndex();
      if (auto update = dyn_cast<ep2::StructUpdateOp>(operation)) row["field_index"] = update.getIndex();
      if (auto imported = dyn_cast<ep2::GlobalImportOp>(operation)) row["table_import"] = imported.getName().str();
      if (auto lookup = dyn_cast<ep2::LookupOp>(operation))
        row["table_access"] = json::Object{{"kind", "lookup"},
            {"table", lookup.getTable().getDefiningOp<ep2::GlobalImportOp>().getName().str()},
            {"key", reference(lookup.getKey())}, {"value", reference(lookup.getResult())}};
      if (auto update = dyn_cast<ep2::UpdateOp>(operation))
        row["table_access"] = json::Object{{"kind", "update"},
            {"table", update.getTable().getDefiningOp<ep2::GlobalImportOp>().getName().str()},
            {"key", reference(update.getKey())}, {"value", reference(update.getValue())}};
      Type record;
      if (auto extract = dyn_cast<ep2::ExtractOp>(operation)) record = extract.getType();
      if (auto emit = dyn_cast<ep2::EmitOp>(operation)) record = emit.getValue().getType();
      if (auto read = dyn_cast<ep2::ExtractOffsetOp>(operation))
        row["packet_read"] = json::Object{{"offset_bits", read.getOffsetAttr().getInt()}};
      if (auto call = dyn_cast<ep2::CallOp>(operation))
        row["packet_read"] = json::Object{{"offset_bits", 150 * 8},
                                         {"length", payloadReadExtent(call.getCallee()).str()}};
      if (record) {
        auto offset = buffers.offsetAt.find(&operation);
        if (offset == buffers.offsetAt.end() || offset->second < 0)
          return reject("missing known upstream packet-buffer offset");
        row["packet_buffer"] = json::Object{{"record_type", typeInfo(record)},
            {"record_width_bits", recordBits(record)}, {"offset_bits", offset->second}};
      }
      operations.push_back(std::move(row));
    }
    for (auto successor : dependencies.getSuccessors(function)) successors.push_back(successor.getName().str());
    stages.push_back(json::Object{{"symbol", function.getName().str()},
        {"event", function->getAttrOfType<StringAttr>("event").getValue().str()},
        {"workers", std::move(workers)}, {"arguments", types(function.getArgumentTypes())},
        {"operations", std::move(operations)}, {"successors", std::move(successors)}});
  }
  llvm::outs() << llvm::formatv("{0:2}\n", json::Value(json::Object{
      {"schema_version", 1}, {"kind", "nfchain-typed-ir-descriptor-v1"},
      {"scope", "ordered straight-line compiler facts; record widths and offsets are bits, not frame traffic or service costs"},
      {"globals", std::move(globals)}, {"ordered_stages", std::move(stages)}}));
  return 0;
}
