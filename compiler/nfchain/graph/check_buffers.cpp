#include "linear_buffer.h"
#include "mlir/IR/BuiltinOps.h"
#include "mlir/IR/MLIRContext.h"
#include "mlir/IR/Verifier.h"
#include "mlir/Parser/Parser.h"
#include "llvm/ADT/STLExtras.h"
#include "llvm/Support/JSON.h"
#include "llvm/Support/raw_ostream.h"

using namespace mlir;
namespace json = llvm::json;

static int reject(llvm::StringRef reason) {
  llvm::errs() << "NFChain graph buffer check failed with " << reason << '\n';
  return 2;
}

static bool readsPayload(StringRef callee) {
  return callee == "nfchain_payload_signature" ||
         callee == "nfchain_payload_signature_header" ||
         callee == "nfchain_payload_signature_body";
}

static int checkGraphBuffers(ModuleOp module) {
  json::Array stages;
  for (auto function : module.getOps<ep2::FuncOp>()) {
    if (function.isExtern() || function.isController()) continue;
    if (!function.isHandler() || !nfchain::linearBufferEvent(function, readsPayload))
      return reject(function.getSymName().str() +
                    " does not carry a single live buffer into its outgoing event");
    stages.push_back(function.getSymName().str());
  }
  if (stages.size() < 2 || stages.size() > 3)
    return reject("expected two or three graph handlers");
  llvm::outs() << json::Value(json::Object{{"handlers", std::move(stages)}}) << '\n';
  return 0;
}

int main(int argc, char **argv) {
  if (argc != 2) return reject("Run nfchain-check-graph-buffers with CUT.mlir");
  MLIRContext context;
  context.loadDialect<ep2::EP2Dialect>();
  auto module = parseSourceFile<ModuleOp>(argv[1], &context);
  if (!module || failed(verify(*module))) return reject("invalid EP2 module");
  return checkGraphBuffers(*module);
}
