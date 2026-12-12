#include "llvm/ADT/STLExtras.h"
#include "llvm/ADT/SmallVector.h"
#include "llvm/IR/Dominators.h"
#include "llvm/IR/Instructions.h"
#include "llvm/IR/IntrinsicInst.h"
#include "llvm/IR/Verifier.h"
#include "llvm/IR/Module.h"
#include "llvm/IRReader/IRReader.h"
#include "llvm/Support/SourceMgr.h"

using namespace llvm;
namespace {

constexpr unsigned Services = 16;

bool integer(const Value *value, uint64_t expected) {
    const auto *number = dyn_cast<ConstantInt>(value);
    return number && number->equalsInt(expected);
}

bool hasSignature(const Function &function, Type *result, ArrayRef<Type *> args) {
    auto *type = function.getFunctionType();
    return function.getCallingConv() == CallingConv::C && !type->isVarArg() &&
           type->getReturnType() == result && type->params() == args;
}

bool domainField(const GetElementPtrInst &address, const Value *record, unsigned index) {
    const auto *type = dyn_cast<StructType>(address.getSourceElementType());
    return address.getPointerOperand() == record && type && type->getNumElements() == 2 &&
           type->getElementType(0)->isIntegerTy(32) && type->getElementType(1)->isIntegerTy(32) &&
           address.getNumIndices() == 2 && integer(address.getOperand(1), 0) &&
           integer(address.getOperand(2), index);
}

bool domainValue(const Value *value, const Value *record, unsigned field) {
    const auto *load = dyn_cast<LoadInst>(value);
    const auto *address = load ? dyn_cast<GetElementPtrInst>(load->getPointerOperand()) : nullptr;
    return load && load->getType()->isIntegerTy(32) && load->isSimple() && address &&
           domainField(*address, record, field);
}

template <typename Matches>
bool guarded(const Function &worker, const DominatorTree &tree, const Instruction &effect,
             CmpInst::Predicate predicate, const Value *argument, Matches matches) {
    // the true edge must reach every path to the effect, even after a join
    for (const auto &block : worker) {
        const auto *branch = dyn_cast<BranchInst>(block.getTerminator());
        if (!branch || !branch->isConditional())
            continue;
        const auto *cond = dyn_cast<ICmpInst>(branch->getCondition());
        if (cond && cond->getPredicate() == predicate && cond->getOperand(0) == argument &&
            matches(cond->getOperand(1)) &&
            tree.dominates(BasicBlockEdge(&block, branch->getSuccessor(0)), effect.getParent()))
            return true;
    }
    return false;
}

bool checkWorker(Function &worker, Function &lookup, Function &update, Function &reply,
                 GlobalVariable &domains, GlobalVariable &depths, GlobalVariable &tickets) {
    const auto *service = worker.getArg(1);
    const auto *ticket = worker.getArg(2);
    const CallInst *domain = nullptr;
    SmallVector<const CallInst *, 4> accesses;
    unsigned depthReads = 0, depthWrites = 0, ticketReads = 0, ticketWrites = 0, replies = 0;
    DominatorTree tree(worker);
    for (const auto &block : worker) {
        for (const auto &instruction : block) {
            const auto *base = dyn_cast<CallBase>(&instruction);
            if (!base)
                continue;
            const auto *call = dyn_cast<CallInst>(base);
            const auto *target = base->getCalledFunction();
            if (!call || !target || call->getFunctionType() != target->getFunctionType() ||
                call->getCallingConv() != CallingConv::C || call->hasOperandBundles())
                return false;
            if (target == &reply) {
                if (call->getArgOperand(0) != worker.getArg(0))
                    return false;
                ++replies;
                continue;
            }
            if (const auto *copy = dyn_cast<MemCpyInst>(call)) {
                if (copy->getIntrinsicID() != Intrinsic::memcpy_inline || !integer(copy->getLength(), 12) || copy->isVolatile())
                    return false;
                continue;
            }
            if (target != &lookup && target != &update)
                return false;
            const auto *table = call->getArgOperand(0);
            const auto *key = call->getArgOperand(1);
            if (table == &domains) {
                if (domain || target != &lookup || key != service)
                    return false;
                domain = call;
            } else {
                if (table == &tickets && key == ticket) {
                    ++(target == &lookup ? ticketReads : ticketWrites);
                } else if (table == &depths && key == service) {
                    ++(target == &lookup ? depthReads : depthWrites);
                } else {
                    return false;
                }
                accesses.push_back(call);
            }
        }
    }
    if (!domain || replies != 1 || ticketReads != 1 || ticketWrites != 1 ||
        depthReads != 1 || depthWrites != 1 ||
        !guarded(worker, tree, *domain, CmpInst::ICMP_SLT, service,
                 [](const Value *limit) { return integer(limit, Services); }))
        return false;
    for (const auto *user : domain->users()) {
        const auto *field = dyn_cast<GetElementPtrInst>(user);
        if (!field || (!domainField(*field, domain, 0) && !domainField(*field, domain, 1)))
            return false;
        for (const auto *use : field->users()) {
            const auto *load = dyn_cast<LoadInst>(use);
            if (!load || load->getType() != service->getType() || !load->isSimple())
                return false;
        }
    }
    return all_of(accesses, [&](const CallInst *access) {
        return guarded(worker, tree, *access, CmpInst::ICMP_SGE, ticket,
                       [&](const Value *start) { return domainValue(start, domain, 0); }) &&
               guarded(worker, tree, *access, CmpInst::ICMP_SLT, ticket,
                       [&](const Value *end) { return domainValue(end, domain, 1); });
    });
}

bool valid(Module &module) {
    auto &context = module.getContext();
    auto *pointer = PointerType::getUnqual(context);
    auto *word = Type::getInt32Ty(context);
    auto *nothing = Type::getVoidTy(context);
    auto *request = module.getFunction("__handler_REQUEST_dispatch");
    auto *completion = module.getFunction("__handler_COMPLETION_complete");
    auto *lookup = module.getFunction("__rt_table_lookup");
    auto *update = module.getFunction("__rt_table_update");
    auto *reply = module.getFunction("__handler_NET_SEND_net_send");
    auto *domains = module.getGlobalVariable("ticket_domains");
    auto *depths = module.getGlobalVariable("queue_depths");
    auto *tickets = module.getGlobalVariable("tickets");
    if (!request || !completion || !lookup || !update || !reply || !domains || !depths || !tickets ||
        module.global_size() != 3 || !module.alias_empty() || !module.ifunc_empty() ||
        !module.getModuleInlineAsm().empty() || !module.getTargetTriple().empty() ||
        !module.getDataLayoutStr().empty())
        return false;
    if (!hasSignature(*request, nothing, {pointer, word, word}) ||
        !hasSignature(*completion, nothing, {pointer, word, word, word}) ||
        !hasSignature(*lookup, pointer, {pointer, word}) ||
        !hasSignature(*update, nothing, {pointer, word, pointer}) ||
        !hasSignature(*reply, nothing, {pointer}) || request->isDeclaration() || completion->isDeclaration())
        return false;
    for (const auto &function : module)
        if (!function.isDeclaration() && &function != request && &function != completion)
            return false;
    for (const auto &global : module.globals()) {
        if (!global.isDeclaration() || global.isThreadLocal() || global.getValueType() != pointer)
            return false;
        for (const auto &use : global.uses()) {
            const auto *call = dyn_cast<CallInst>(use.getUser());
            if (!call || !call->isArgOperand(&use) || call->getArgOperandNo(&use) != 0 ||
                (call->getCalledFunction() != lookup && call->getCalledFunction() != update))
                return false;
        }
    }
    return checkWorker(*request, *lookup, *update, *reply, *domains, *depths, *tickets) &&
           checkWorker(*completion, *lookup, *update, *reply, *domains, *depths, *tickets);
}

} // namespace

int main(int argc, char **argv) {
    if (argc != 2) {
        errs() << "Run verify-steering with WORKER.ll\n";
        return 2;
    }
    LLVMContext context;
    SMDiagnostic diagnostic;
    auto module = parseIRFile(argv[1], diagnostic, context);
    if (!module) {
        diagnostic.print(argv[0], errs());
        return 2;
    }
    if (verifyModule(*module, &errs()) || !valid(*module)) {
        errs() << "expected all steering state to be guarded by the service ticket domain\n";
        return 2;
    }
    outs() << "{\"kind\":\"steering-service-ticket-interval-v1\",\"services\":" << Services
           << ",\"route_argument\":1,\"ticket_argument\":2}\n";
}
