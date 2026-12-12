#include "ep2/dialect/Dialect.h"
#include "ep2/passes/LiftUtils.h"
#include "mlir/IR/BuiltinOps.h"
#include "mlir/IR/Verifier.h"
#include "mlir/Parser/Parser.h"
#include "llvm/ADT/DenseMap.h"
#include "llvm/ADT/DenseSet.h"
#include "llvm/Support/JSON.h"
#include "llvm/Support/raw_ostream.h"

using namespace mlir;

struct SourceValue {
  bool isArgument;
  unsigned index;
  unsigned result;

  llvm::json::Object describe() const {
    if (isArgument)
      return llvm::json::Object{{"arg", index}};
    return llvm::json::Object{{"op", index}, {"result", result}};
  }
};

// keep coordinates in the unsplit handler. A value received by this stage
// retains its original identity if it is passed across the next handoff
static StringRef split(ep2::FuncOp &tail, unsigned cut,
                       SmallVectorImpl<unsigned> &opOrigins,
                       SmallVectorImpl<SourceValue> &argumentOrigins,
                       llvm::json::Array &payload) {
  auto &body = tail.getBody().front();
  llvm::DenseSet<Operation *> sink;
  for (auto [origin, operation] : llvm::zip_equal(opOrigins, body)) {
    if (origin >= cut)
      sink.insert(&operation);
  }

  // recreate constant and global handles where their only users reside. This
  // keeps terminal atoms and table handles out of the transferred arguments
  for (Operation &operation : llvm::reverse(body))
    if (isa<ep2::ConstantOp, ep2::GlobalImportOp>(operation) &&
        !operation.use_empty() && llvm::all_of(operation.getUsers(), [&](Operation *user) {
          return sink.contains(user);
        }))
      sink.insert(&operation);

  SmallVector<unsigned> prefixOrigins, suffixOrigins;
  for (auto [origin, operation] : llvm::zip_equal(opOrigins, body))
    (sink.contains(&operation) ? suffixOrigins : prefixOrigins).push_back(origin);
  if (prefixOrigins.empty())
    return "suffix index leaves an empty stage";

  llvm::DenseSet<Value> unused;
  auto [prefix, suffix] = ep2::functionSplitter(tail, sink, unused);
  tail.erase();
  tail = suffix;
  if (failed(verify(prefix->getParentOp())))
    return "the materialized split did not verify";

  auto &prefixBody = prefix.getBody().front();
  if (prefixBody.getOperations().size() != prefixOrigins.size() + 3 ||
      suffix.getBody().front().getOperations().size() != suffixOrigins.size())
    return "split changed the original stage operation sequence";
  llvm::DenseMap<Operation *, unsigned> origins;
  auto operation = prefixBody.begin();
  for (unsigned origin : prefixOrigins)
    origins[&*operation++] = origin;
  auto event = dyn_cast<ep2::InitOp>(&*operation++);
  auto dispatch = dyn_cast<ep2::ReturnOp>(&*operation);
  if (!event || !dispatch || !llvm::hasSingleElement(dispatch->getOperands()) ||
      dispatch->getOperand(0) != event.getOutput() || event.getArgs().size() != suffix.getNumArguments())
    return "missing the generated prefix event";

  SmallVector<SourceValue> nextArguments;
  for (Value value : event.getArgs()) {
    if (auto arg = dyn_cast<BlockArgument>(value))
      nextArguments.push_back(argumentOrigins[arg.getArgNumber()]);
    else if (auto result = dyn_cast<OpResult>(value); result && origins.count(result.getOwner()))
      nextArguments.push_back({false, origins.lookup(result.getOwner()), result.getResultNumber()});
    else
      return "handoff uses a value outside the original prefix";
  }
  for (const auto &value : nextArguments)
    payload.push_back(value.describe());
  argumentOrigins.assign(nextArguments.begin(), nextArguments.end());
  opOrigins.assign(suffixOrigins.begin(), suffixOrigins.end());
  return {};
}

static int reject(StringRef reason) {
  llvm::errs() << "alkali-ordered-split failed with " << reason << '\n';
  return 2;
}

int main(int argc, char **argv) {
  if (argc < 3)
    return reject("Run alkali-ordered-split with INPUT.mlir --check-input | SUFFIX_INDEX [SUFFIX_INDEX ...]");
  const bool checkOnly = argc == 3 && StringRef(argv[2]) == "--check-input";
  // upstream assigns signed 32-bit binary-tree generation indices
  if (argc - 2 > 30)
    return reject("too many cuts for the Alkali generation index");
  SmallVector<unsigned> cuts;
  for (int i = checkOnly ? argc : 2; i < argc; ++i) {
    unsigned cut;
    if (StringRef(argv[i]).getAsInteger(10, cut) || cut == 0 ||
        (!cuts.empty() && cut <= cuts.back()))
      return reject("suffix indices must be positive and strictly increasing");
    cuts.push_back(cut);
  }

  MLIRContext context;
  context.loadDialect<ep2::EP2Dialect>();
  auto module = parseSourceFile<ModuleOp>(argv[1], &context);
  if (!module || failed(verify(*module)))
    return reject("expected a verified EP2 module");

  ep2::FuncOp tail;
  for (auto function : module->getOps<ep2::FuncOp>()) {
    if (function.isExtern())
      continue;
    if (tail || !function.isHandler() || !function.getBody().hasOneBlock() ||
        function->hasAttr("instances") || function->hasAttr("generationIndex"))
      return reject("expected one unplaced, straight-line ingress handler");
    tail = function;
  }
  if (!tail)
    return reject("missing ingress handler");

  auto &body = tail.getBody().front();
  if (body.empty() || !isa<ep2::TerminateOp>(body.back()))
    return reject("expected a terminated ingress handler");
  SmallVector<unsigned> opOrigins;
  unsigned returns = 0;
  for (Operation &operation : body) {
    if (operation.getNumRegions() || operation.getNumSuccessors() || operation.hasAttr("sink"))
      return reject("cannot split nested, branching or marked operations");
    if (auto init = dyn_cast<ep2::InitOp>(operation)) {
      auto type = dyn_cast<ep2::StructType>(init.getOutput().getType());
      if (type && type.getIsEvent() && !checkOnly && opOrigins.size() < cuts.back())
        return reject("outgoing event creation belongs in the final stage");
    }
    if (isa<ep2::ReturnOp>(operation)) {
      if (!checkOnly && opOrigins.size() < cuts.back())
        return reject("terminal dispatch belongs in the final stage");
      ++returns;
    }
    opOrigins.push_back(opOrigins.size());
  }
  if (returns != 1)
    return reject("expected one outgoing event");
  if (checkOnly)
    return 0;

  SmallVector<SourceValue> argumentOrigins;
  for (unsigned i = 0; i < tail.getNumArguments(); ++i)
    argumentOrigins.push_back({true, i, 0});
  llvm::json::Array handoffs;
  for (unsigned cut : cuts) {
    llvm::json::Array payload;
    if (StringRef failure = split(tail, cut, opOrigins, argumentOrigins, payload); !failure.empty())
      return reject(failure);
    handoffs.push_back(std::move(payload));
  }
  if (cuts.size() == 1)
    llvm::errs() << handoffs.front() << '\n';
  else
    llvm::errs() << llvm::json::Value(std::move(handoffs)) << '\n';
  module->print(llvm::outs());
  llvm::outs() << '\n';
  return 0;
}
