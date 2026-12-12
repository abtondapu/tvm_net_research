// bind the RPC adapter's message key to its EP2 and raw LLVM worker
#include "ep2/dialect/Dialect.h"
#include "ep2/lang/Lexer.h"
#include "mlir/Dialect/SCF/IR/SCF.h"
#include "mlir/IR/BuiltinOps.h"
#include "mlir/IR/Verifier.h"
#include "mlir/Parser/Parser.h"
#include "llvm/ADT/StringSwitch.h"
#include "llvm/IR/Instructions.h"
#include "llvm/IR/IntrinsicInst.h"
#include "llvm/IR/Verifier.h"
#include "llvm/IRReader/IRReader.h"
#include "llvm/Support/SourceMgr.h"

using namespace mlir;
namespace {
namespace dialect = mlir::ep2;

constexpr llvm::StringLiteral Worker = "__handler_FRAGMENT_admit";
constexpr llvm::StringLiteral Terminal = "__handler_NET_SEND_net_send";
constexpr llvm::StringLiteral Table = "messages";
constexpr unsigned SourceKey = 2;
constexpr unsigned LoweredKey = 1;
constexpr unsigned MessageSlots = 32768;

static int reject(StringRef message) {
  llvm::errs() << "alkali-verify-rpc failed with " << message << '\n';
  return 2;
}

int verifySource(const char *path) {
  MLIRContext context;
  context.loadDialect<dialect::EP2Dialect, scf::SCFDialect>();
  auto module = parseSourceFile<ModuleOp>(path, &context);
  if (!module || failed(verify(*module)) || !(*module)->getAttrs().empty())
    return reject("expected a verified unplaced EP2 module");
  dialect::GlobalOp table;
  dialect::FuncOp worker;
  dialect::FuncOp terminal;
  for (Operation &op : (*module).getBody()->getOperations()) {
    if (auto global = dyn_cast<dialect::GlobalOp>(op)) {
      if (table || global->getAttrs().size() != 1 ||
          !global->getAttrOfType<StringAttr>("name") ||
          !isa<dialect::TableType>(global.getResult().getType()))
        return reject("expected one table");
      table = global;
      continue;
    }
    auto function = dyn_cast<dialect::FuncOp>(op);
    if (!function)
      return reject("expected an EP2 handler");
    auto kind = function->getAttrOfType<StringAttr>("type");
    auto event = function->getAttrOfType<StringAttr>("event");
    auto atom = function->getAttrOfType<StringAttr>("atom");
    if (!kind || kind.getValue() != "handler" || !event || event.getValue().empty() ||
        !atom || atom.getValue().empty() || !function.getBody().hasOneBlock())
      return reject("expected unplaced worker and terminal handlers");
    for (NamedAttribute attr : function->getAttrs()) {
      if (!llvm::StringSwitch<bool>(attr.getName().strref())
               .Cases("sym_name", "function_type", "type", "event", "atom", true)
               .Case("extern", isa<BoolAttr>(attr.getValue()))
               .Case("sym_visibility", attr.getValue() == StringAttr::get(&context, "private"))
               .Default(false))
        return reject("unexpected handler placement or attribute");
    }
    if (function.isExtern()) {
      if (terminal || !llvm::hasSingleElement(function.getBody().front()) ||
          !isa<dialect::TerminateOp>(function.getBody().front().front()))
        return reject("terminal must have no internal effects");
      terminal = function;
    } else {
      if (worker)
        return reject("expected one stateful worker");
      worker = function;
    }
  }
  if (!table || table.getName() != Table ||
      !worker || worker.getName() != Worker ||
      !terminal || terminal.getName() != Terminal)
    return reject("worker, table or terminal differs from the RPC adapter");

  auto &body = worker.getBody().front();
  auto arguments = body.getArguments();
  auto terminalArgs = terminal.getArgumentTypes();
  auto event = terminal->getAttrOfType<StringAttr>("event");
  auto route = terminal->getAttrOfType<StringAttr>("atom");
  if (arguments.size() != 6 || !isa<dialect::ContextType>(arguments[0].getType()) ||
      !isa<dialect::BufferType>(arguments[1].getType()) ||
      !llvm::all_of(arguments.drop_front(2), [](BlockArgument arg) {
        return arg.getType().isSignlessInteger(32);
      }) || !worker.getResultTypes().empty() || !terminal.getResultTypes().empty() ||
      event.getValue() != "NET_SEND" || route.getValue() != "net_send" ||
      worker->getAttrOfType<StringAttr>("event").getValue() != "FRAGMENT" ||
      worker->getAttrOfType<StringAttr>("atom").getValue() != "admit" ||
      body.getOperations().size() < 3 ||
      terminalArgs.size() != 2 || terminalArgs[0] != arguments[0].getType() ||
      terminalArgs[1] != arguments[1].getType())
    return reject("expected a typed reply terminal");
  auto tail = body.rbegin();
  ++tail;
  auto returned = dyn_cast<dialect::ReturnOp>(&*tail++);
  auto reply = dyn_cast<dialect::InitOp>(&*tail);
  if (!returned || !reply || returned->getNumOperands() != 1 ||
      returned->getOperand(0) != reply.getOutput() || !reply.getOutput().hasOneUse())
    return reject("expected a single reply to the external terminal");
  auto payload = reply.getArgs();
  auto type = dyn_cast<dialect::StructType>(reply.getOutput().getType());
  if (payload.size() != 3 || payload[1] != arguments[0] || payload[2] != arguments[1] ||
      !type || !type.getIsEvent() || type.getName() != event.getValue() ||
      !llvm::equal(type.getElementTypes(), terminal.getArgumentTypes()))
    return reject("reply event differs from the external terminal");
  auto atom = payload[0].getDefiningOp<dialect::ConstantOp>();
  if (!atom || !isa<dialect::AtomType>(payload[0].getType()) || atom.getValue() != route)
    return reject("reply atom differs from the external terminal");

  auto tableType = cast<dialect::TableType>(table.getResult().getType());
  auto valueType = dyn_cast<dialect::StructType>(tableType.getValueType());
  if (tableType.getSize() != MessageSlots || !tableType.getKeyType().isSignlessInteger(32) ||
      !valueType || valueType.getIsEvent() || valueType.getElementTypes().size() != 3 ||
      !llvm::all_of(valueType.getElementTypes(), [](Type field) { return field.isSignlessInteger(32); }))
    return reject("table shape differs from the RPC state ABI");

  Value key;
  unsigned lookups = 0, updates = 0, emits = 0;
  auto inspectAccess = [&](Value handle, Value operand) {
    auto imported = handle.getDefiningOp<dialect::GlobalImportOp>();
    auto arg = dyn_cast<BlockArgument>(operand);
    if (!imported || imported.getName() != table.getName() ||
        handle.getType() != table.getResult().getType() || !arg ||
        arg.getOwner() != &body || !operand.getType().isSignlessInteger(32) ||
        (key && key != operand))
      return false;
    key = operand;
    return true;
  };
  WalkResult inspected = worker.walk([&](Operation *op) {
    if (op == worker)
      return WalkResult::advance();
    if (auto lookup = dyn_cast<dialect::LookupOp>(op)) {
      ++lookups;
      return lookup.getResult().getType() == valueType &&
             inspectAccess(lookup.getTable(), lookup.getKey()) ? WalkResult::advance() : WalkResult::interrupt();
    }
    if (auto update = dyn_cast<dialect::UpdateOp>(op)) {
      ++updates;
      return update.getValue().getType() == valueType &&
             inspectAccess(update.getTable(), update.getKey()) ? WalkResult::advance() : WalkResult::interrupt();
    }
    if (auto imported = dyn_cast<dialect::GlobalImportOp>(op)) {
      if (imported.getName() != table.getName() || !llvm::all_of(imported.getResult().getUses(),
            [](OpOperand &use) {
              return use.getOperandNumber() == 0 && isa<dialect::LookupOp, dialect::UpdateOp>(use.getOwner());
            }))
        return WalkResult::interrupt();
      return WalkResult::advance();
    }
    if (auto emit = dyn_cast<dialect::EmitOp>(op)) {
      auto decision = dyn_cast<dialect::StructType>(emit.getValue().getType());
      return emit->getBlock() == &body && emit.getBuffer() == arguments[1] && ++emits == 1 &&
             decision && !decision.getIsEvent() && decision.getElementTypes().size() == 2 &&
             llvm::all_of(decision.getElementTypes(), [](Type field) { return field.isSignlessInteger(32); })
          ? WalkResult::advance() : WalkResult::interrupt();
    }
    if (auto init = dyn_cast<dialect::InitOp>(op)) {
      auto record = dyn_cast<dialect::StructType>(init.getOutput().getType());
      return init == reply || (record && !record.getIsEvent() && init.getArgs().empty())
          ? WalkResult::advance() : WalkResult::interrupt();
    }
    if (auto cmp = dyn_cast<dialect::CmpOp>(op)) {
      auto type = cmp.getLhs().getType();
      if (!type.isSignlessInteger() || type != cmp.getRhs().getType() ||
          !llvm::is_contained({-::ep2::tok_cmp_eq, -::ep2::tok_cmp_le, -::ep2::tok_cmp_ge,
                              static_cast<int>('<'), static_cast<int>('>')}, cmp.getPredicate())) {
        cmp.emitError("unsupported RPC comparison");
        return WalkResult::interrupt();
      }
      return WalkResult::advance();
    }
    if (auto field = dyn_cast<dialect::StructAccessOp>(op)) {
      auto fields = cast<dialect::StructType>(field.getInput().getType()).getElementTypes();
      if (field.getIndex() >= fields.size() || fields[field.getIndex()] != field.getOutput().getType()) {
        field.emitError("invalid RPC record field read");
        return WalkResult::interrupt();
      }
      return WalkResult::advance();
    }
    if (auto field = dyn_cast<dialect::StructUpdateOp>(op)) {
      auto input = field.getInput().getType();
      auto fields = cast<dialect::StructType>(input).getElementTypes();
      if (field.getIndex() >= fields.size() || fields[field.getIndex()] != field.getNewValue().getType() ||
          input != field.getOutput().getType()) {
        field.emitError("invalid RPC record field update");
        return WalkResult::interrupt();
      }
      return WalkResult::advance();
    }
    if (isa<dialect::ReturnOp>(op))
      return op == returned ? WalkResult::advance() : WalkResult::interrupt();
    return isa<dialect::AddOp, dialect::BitCastOp, dialect::ConstantOp,
               dialect::NopOp, dialect::TerminateOp,
               scf::IfOp, scf::YieldOp>(op)
        ? WalkResult::advance() : WalkResult::interrupt();
  });
  if (inspected.wasInterrupted() || lookups != 1 || updates != 1)
    return reject("expected a single lookup and update with the same direct worker key");
  if (key != arguments[SourceKey])
    return reject("table key differs from the adapter's message argument");
  if (emits != 1)
    return reject("expected a single reply record");
  return 0;
}

bool hasABI(const llvm::Function &function, llvm::Type *result,
            llvm::ArrayRef<llvm::Type *> parameters) {
  auto *signature = function.getFunctionType();
  return !signature->isVarArg() && signature->getReturnType() == result &&
         signature->params() == parameters && function.getCallingConv() == llvm::CallingConv::C &&
         function.getAttributes().isEmpty() && function.hasExternalLinkage();
}

bool loadedBufferField(const llvm::Value *value, const llvm::Value *buffer, unsigned field,
                       llvm::Type *pointer, llvm::Type *word) {
  auto *load = llvm::dyn_cast<llvm::LoadInst>(value);
  auto *slot = load ? llvm::dyn_cast<llvm::GetElementPtrInst>(load->getPointerOperand()) : nullptr;
  if (!slot || slot->getPointerOperand() != buffer || slot->getNumIndices() != 2 ||
      !load->isSimple())
    return false;
  auto *record = llvm::dyn_cast<llvm::StructType>(slot->getSourceElementType());
  if (!record || record->isPacked() || record->getNumElements() != 3 ||
      record->getElementType(0) != pointer || record->getElementType(1) != word ||
      record->getElementType(2) != word)
    return false;
  auto index = slot->idx_begin();
  auto *base = llvm::dyn_cast<llvm::ConstantInt>(index++->get());
  auto *member = llvm::dyn_cast<llvm::ConstantInt>(index->get());
  return base && base->isZero() && member && member->equalsInt(field) &&
         load->getType() == record->getElementType(field);
}

int verifyLowering(const char *path) {
  llvm::LLVMContext context;
  llvm::SMDiagnostic diagnostic;
  auto module = llvm::parseIRFile(path, diagnostic, context);
  if (!module) {
    diagnostic.print("alkali-verify-rpc", llvm::errs());
    return 2;
  }
  if (!module->getTargetTriple().empty() || !module->getDataLayoutStr().empty() ||
      !module->alias_empty() || !module->ifunc_empty() || !module->getModuleInlineAsm().empty() ||
      llvm::verifyModule(*module, &llvm::errs()))
    return reject("expected verified target-neutral LLVM");
  auto *pointer = llvm::PointerType::getUnqual(context);
  auto *word = llvm::Type::getInt32Ty(context);
  auto *nothing = llvm::Type::getVoidTy(context);
  auto *worker = module->getFunction(Worker);
  auto *terminal = module->getFunction(Terminal);
  auto *table = module->getGlobalVariable(Table);
  auto *lookup = module->getFunction("__rt_table_lookup");
  auto *update = module->getFunction("__rt_table_update");
  if (!worker || worker->isDeclaration() || !hasABI(*worker, nothing, {pointer, word, word, word, word}) ||
      !terminal || !terminal->isDeclaration() || !hasABI(*terminal, nothing, {pointer}) ||
      !lookup || !lookup->isDeclaration() || !hasABI(*lookup, pointer, {pointer, word}) ||
      !update || !update->isDeclaration() || !hasABI(*update, nothing, {pointer, word, pointer}) ||
      !table || !table->isDeclaration() || !table->hasExternalLinkage() ||
      table->getValueType() != pointer || table->getAddressSpace() != 0 || table->isThreadLocal() ||
      table->isConstant() || table->hasSection() ||
      table->getVisibility() != llvm::GlobalValue::DefaultVisibility ||
      !llvm::hasSingleElement(module->globals()))
    return reject("lowered worker, table or callback ABI differs from the adapter");

  for (const auto &function : *module)
    if (&function != worker && !function.isDeclaration())
      return reject("unexpected definition outside the RPC worker");
  const llvm::CallBase *lookupCall = nullptr;
  const llvm::CallBase *updateCall = nullptr;
  unsigned lookups = 0, updates = 0, replies = 0, copies = 0;
  for (const auto &block : *worker) {
    for (const auto &instruction : block) {
      auto *call = llvm::dyn_cast<llvm::CallBase>(&instruction);
      if (!call)
        continue;
      auto *callee = call->getCalledFunction();
      if (!callee || !llvm::isa<llvm::CallInst>(call) ||
          call->getCallingConv() != llvm::CallingConv::C || call->hasOperandBundles() ||
          call->getFunctionType() != callee->getFunctionType())
        return reject("unexpected call in the lowered RPC worker");
      if (callee == lookup || callee == update) {
        if (!call->getAttributes().isEmpty() || call->getArgOperand(0) != table ||
            call->getArgOperand(1) != worker->getArg(LoweredKey))
          return reject("lowered table key differs from the adapter's message argument");
        if (callee == lookup) {
          lookupCall = call;
          ++lookups;
        } else {
          updateCall = call;
          ++updates;
        }
      } else if (callee == terminal) {
        if (!call->getAttributes().isEmpty() || call->getArgOperand(0) != worker->getArg(0))
          return reject("lowered terminal receives a different reply buffer");
        ++replies;
      } else {
        auto *copy = llvm::dyn_cast<llvm::MemCpyInlineInst>(call);
        if (!copy || !copy->getLength()->equalsInt(8) || copy->isVolatile())
          return reject("unexpected callback or reply width in the lowered RPC worker");
        auto *output = llvm::dyn_cast<llvm::GetElementPtrInst>(copy->getRawDest());
        auto *reply = worker->getArg(0);
        if (!output || output->getSourceElementType() != llvm::Type::getInt8Ty(context) ||
            output->getNumIndices() != 1 ||
            !loadedBufferField(output->getPointerOperand(), reply, 0, pointer, word) ||
            !loadedBufferField(output->idx_begin()->get(), reply, 2, pointer, word))
          return reject("lowered copy destination differs from the reply cursor");
        ++copies;
      }
    }
  }
  if (lookups != 1 || updates != 1 || replies != 1 || copies != 1 || !table->hasNUses(2))
    return reject("lowered RPC table uses or reply count differ");
  auto *value = updateCall->getArgOperand(2);
  auto *merged = llvm::dyn_cast<llvm::PHINode>(value);
  if (value != lookupCall && (!merged || !llvm::all_of(merged->incoming_values(),
        [&](const llvm::Use &incoming) { return incoming.get() == lookupCall; })))
    return reject("lowered table update does not use the private lookup snapshot");
  return 0;
}

} // namespace

int main(int argc, char **argv) {
  bool ownership = argc == 4 && StringRef(argv[3]) == "--ownership";
  if (argc != 2 && argc != 3 && !ownership)
    return reject("Run alkali-verify-rpc with INPUT.mlir [LOWERED.ll [--ownership]]");
  if (int result = verifySource(argv[1]))
    return result;
  if (argc == 2) {
    llvm::outs() << "verified RPC source message argument 2\n";
    return 0;
  }
  if (int result = verifyLowering(argv[2]))
    return result;
  if (ownership) {
    llvm::outs() << "{\"kind\":\"rpc-message-ownership-v1\",\"worker\":\"" << Worker
                 << "\",\"table\":\"" << Table << "\",\"source_key_argument\":" << SourceKey
                 << ",\"lowered_key_argument\":" << LoweredKey << ",\"message_slots\":" << MessageSlots << "}\n";
  } else {
    llvm::outs() << "verified RPC source message argument 2 and lowered table key argument 1\n";
  }
}
