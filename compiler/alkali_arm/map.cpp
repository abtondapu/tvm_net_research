#include "../nfchain/graph/linear_buffer.h"
#include "ep2/passes/Mapping.h"
#include "llvm/ADT/StringMap.h"
#include "llvm/ADT/StringSet.h"
#include "llvm/Support/FileSystem.h"
#include "llvm/Support/FormatVariadic.h"
#include "llvm/Support/JSON.h"
#include "llvm/Support/MemoryBuffer.h"
#include "llvm/Support/SHA256.h"
#include "llvm/ADT/StringExtras.h"
#include "llvm/Support/raw_ostream.h"
#include "mlir/Dialect/Arith/IR/Arith.h"
#include "mlir/Dialect/ControlFlow/IR/ControlFlow.h"
#include "mlir/Dialect/SCF/IR/SCF.h"
#include "mlir/IR/BuiltinOps.h"
#include "mlir/IR/Verifier.h"
#include "mlir/Parser/Parser.h"

#include <algorithm>
#include <climits>
#include <optional>
#include <random>
#include <string>

using namespace mlir;
using namespace mlir::ep2;
namespace json = llvm::json;

namespace {
struct Target {
  std::vector<std::string> workers;
  llvm::StringMap<int> operations, calls, tables;
  llvm::StringSet<> readOnlyCalls;
  int stageLimit, serviceTarget, defaultCost, handoffCost;
};

std::optional<int> bounded(const json::Object &spec, StringRef name, int min,
                           int max) {
  auto v = spec.getInteger(name);
  if (!v || *v < min || *v > max)
    return {};
  return *v;
}

bool costs(const json::Object &spec, StringRef name, llvm::StringMap<int> &out) {
  auto *object = spec.getObject(name);
  if (!object)
    return false;
  for (const auto &entry : *object) {
    auto cost = entry.second.getAsInteger();
    if (entry.first.str().empty() || !cost || *cost < 0 || *cost > 100000000)
      return false;
    out[entry.first.str()] = *cost;
  }
  return true;
}

std::optional<Target> loadTarget(StringRef path) {
  auto data = llvm::MemoryBuffer::getFile(path);
  if (!data)
    return {};
  auto parsed = json::parse((*data)->getBuffer());
  if (!parsed) {
    llvm::consumeError(parsed.takeError());
    return {};
  }
  auto *spec = parsed->getAsObject();
  if (!spec || spec->size() != 10 ||
      spec->getString("schema") != "alkali-arm-target-v1")
    return {};
  Target target;
  auto stages = bounded(*spec, "max_stages", 1, 64);
  auto service = bounded(*spec, "service_target_ns", 1, 100000000);
  auto ordinary = bounded(*spec, "default_op_ns", 1, 100000000);
  auto handoff = bounded(*spec, "handoff_ns", 0, 100000000);
  auto *workers = spec->getArray("workers");
  auto *readOnlyCalls = spec->getArray("read_only_calls");
  if (!stages || !service || !ordinary || !handoff || !workers ||
      workers->empty() || workers->size() > 64 || !readOnlyCalls ||
      !costs(*spec, "operation_ns", target.operations) ||
      !costs(*spec, "external_call_ns", target.calls) ||
      !costs(*spec, "table_access_ns", target.tables))
    return {};
  llvm::StringSet<> names;
  for (const auto &worker : *workers) {
    auto name = worker.getAsString();
    if (!name || name->empty() || !names.insert(*name).second)
      return {};
    target.workers.push_back(name->str());
  }
  for (const auto &call : *readOnlyCalls) {
    auto name = call.getAsString();
    if (!name || name->empty() || !target.readOnlyCalls.insert(*name).second)
      return {};
  }
  target.stageLimit = *stages;
  target.serviceTarget = *service;
  target.defaultCost = *ordinary;
  target.handoffCost = *handoff;
  return target;
}

struct OwnerDomain {
  unsigned routeArgument;
  std::string domainTable;
  llvm::StringMap<int> tableKeys;
  llvm::StringSet<> handlers;
};

std::optional<OwnerDomain> loadDomain(StringRef path, StringRef sourcePath) {
  auto data = llvm::MemoryBuffer::getFile(path);
  auto source = llvm::MemoryBuffer::getFile(sourcePath);
  if (!data || !source)
    return {};
  auto parsed = json::parse((*data)->getBuffer());
  if (!parsed) {
    llvm::consumeError(parsed.takeError());
    return {};
  }
  auto *object = parsed->getAsObject();
  auto fingerprint = llvm::SHA256::hash(llvm::arrayRefFromStringRef((*source)->getBuffer()));
  if (!object || object->size() != 6 ||
      object->getString("schema") != "alkali-arm-owner-domain-v1" ||
      object->getString("source_sha256") != llvm::toHex(llvm::ArrayRef<uint8_t>(fingerprint), true))
    return {};
  auto route = bounded(*object, "route_argument", 0, 64);
  auto *handlers = object->getArray("handlers");
  auto domainTable = object->getString("domain_table");
  OwnerDomain domain;
  if (!route || !handlers || handlers->size() < 2 || !domainTable ||
      !costs(*object, "table_keys", domain.tableKeys))
    return {};
  auto domainKey = domain.tableKeys.find(*domainTable);
  if (domainKey == domain.tableKeys.end() || domainKey->second != *route)
    return {};
  domain.domainTable = domainTable->str();
  for (const auto &handler : *handlers) {
    auto name = handler.getAsString();
    if (!name || name->empty() || !domain.handlers.insert(*name).second)
      return {};
  }
  domain.routeArgument = *route;
  return domain;
}

struct Access {
  std::string table;
  Value key;
  bool writes;
};
struct Effects {
  SmallVector<Access> accesses;
  bool unsupported = false;
};

Effects getEffects(ep2::FuncOp handler, const Target &target) {
  Effects effects;
  handler.walk([&](Operation *op) {
    Value table, key;
    bool writes = false;
    if (auto lookup = dyn_cast<ep2::LookupOp>(op)) {
      table = lookup.getTable();
      key = lookup.getKey();
    } else if (auto update = dyn_cast<ep2::UpdateOp>(op)) {
      table = update.getTable();
      key = update.getKey();
      writes = true;
    } else {
      if (auto call = dyn_cast<ep2::CallOp>(op))
        effects.unsupported |= !target.readOnlyCalls.contains(call.getCallee());
      if (auto imported = dyn_cast<ep2::GlobalImportOp>(op))
        effects.unsupported |= !isa<ep2::TableType>(imported.getResult().getType()) ||
            llvm::any_of(imported.getResult().getUsers(), [](Operation *user) {
              return !isa<ep2::LookupOp, ep2::UpdateOp>(user);
            });
      effects.unsupported |= isa<ep2::UpdateAtomicOp, ep2::StoreOp, ep2::AssignOp,
          ep2::BufferPoolAllocOp, ep2::BufferPoolFetchOp, ep2::BufferPoolCommitOp>(op);
      return;
    }
    auto imported = table.getDefiningOp<ep2::GlobalImportOp>();
    if (!imported) {
      effects.unsupported = true;
      return;
    }
    effects.accesses.push_back({imported.getName().str(), key, writes});
  });
  return effects;
}

SmallVector<std::string> tableUpdateOrder(const HandlerPipeline &pipeline,
                                          const Target &target) {
  SmallVector<std::string> updates;
  for (auto handler : pipeline) {
    auto effects = getEffects(handler, target);
    for (const auto &access : effects.accesses)
      if (access.writes)
        updates.push_back(access.table);
  }
  return updates;
}

struct StageOwnership {
  std::optional<unsigned> keyArgument;
  std::vector<std::string> writable;
  bool replicable = false;
};

std::optional<SmallVector<StageOwnership>>
ownership(const HandlerPipeline &pipeline, const Target &target) {
  llvm::StringMap<unsigned> home;
  SmallVector<Effects> facts;
  for (auto [index, handler] : llvm::enumerate(pipeline)) {
    facts.push_back(getEffects(handler, target));
    if (facts.back().unsupported)
      return {};
    for (const Access &access : facts.back().accesses) {
      if (access.writes && home.try_emplace(access.table, index).first->second != index)
        return {};
    }
  }
  SmallVector<StageOwnership> result;
  for (auto [index, effects] : llvm::enumerate(facts)) {
    StageOwnership state;
    llvm::StringSet<> seen;
    Value key;
    bool consistent = true;
    for (const Access &access : effects.accesses) {
      auto owner = home.find(access.table);
      if (owner == home.end())
        continue;
      if (owner->second != index)
        return {};
      if (seen.insert(access.table).second)
        state.writable.push_back(access.table);
      if (key && key != access.key)
        consistent = false;
      key = access.key;
    }
    if (auto argument = dyn_cast_or_null<BlockArgument>(key)) {
      auto handler = pipeline[index];
      if (consistent && argument.getOwner() == &handler.getBody().front() &&
          isa<IntegerType>(argument.getType()))
        state.keyArgument = argument.getArgNumber();
    }
    state.replicable = state.writable.empty() || state.keyArgument.has_value();
    llvm::sort(state.writable);
    result.push_back(std::move(state));
  }
  return result;
}

std::optional<SmallVector<StageOwnership>>
coResidentOwnership(const HandlerPipeline &handlers, const Target &target, const OwnerDomain &domain) {
  if (handlers.size() != domain.handlers.size())
    return {};
  SmallVector<StageOwnership> result;
  for (ep2::FuncOp handler : handlers) {
    auto args = handler.getBody().front().getArguments();
    auto effects = getEffects(handler, target);
    if (!domain.handlers.contains(handler.getName()) || effects.unsupported ||
        domain.routeArgument >= args.size() || !isa<IntegerType>(args[domain.routeArgument].getType()))
      return {};
    llvm::StringSet<> writable;
    bool readsDomain = false;
    for (const auto &access : effects.accesses) {
      auto expected = domain.tableKeys.find(access.table);
      if (expected == domain.tableKeys.end() || size_t(expected->second) >= args.size() ||
          access.key != args[expected->second] || !isa<IntegerType>(access.key.getType()))
        return {};
      if (access.table == domain.domainTable) {
        if (access.writes)
          return {};
        readsDomain = true;
      }
      if (access.writes)
        writable.insert(access.table);
    }
    StageOwnership state;
    state.keyArgument = domain.routeArgument;
    state.replicable = true;
    for (const auto &entry : writable)
      state.writable.push_back(entry.getKey().str());
    llvm::sort(state.writable);
    if (!readsDomain || state.writable.empty() || (!result.empty() && result.front().writable != state.writable))
      return {};
    result.push_back(std::move(state));
  }
  return result;
}

int fallback(const llvm::StringMap<int> &map, StringRef key, int value) {
  auto found = map.find(key);
  return found == map.end() ? value : found->second;
}

class ArmModel final : public PerformanceModel {
public:
  explicit ArmModel(Target target) : target(std::move(target)) {}
  Target target;
  HandlerPipeline sharedHandlers;
  SmallVector<StageOwnership> sharedOwners;

  int getAccessOverhead(ep2::GlobalOp global) override {
    return fallback(target.tables, global.getName(), fallback(target.tables, "*", 0));
  }
  int getLatency(ep2::FuncOp handler) override {
    int64_t latency = 0;
    handler.walk([&](Operation *op) {
      if (op == handler.getOperation())
        return;
      int ns = fallback(target.operations, op->getName().getStringRef(), target.defaultCost);
      if (auto call = dyn_cast<ep2::CallOp>(op))
        ns = fallback(target.calls, call.getCallee(), ns);
      Value table;
      if (auto lookup = dyn_cast<ep2::LookupOp>(op))
        table = lookup.getTable();
      else if (auto update = dyn_cast<ep2::UpdateOp>(op))
        table = update.getTable();
      if (table) {
        auto imported = table.getDefiningOp<ep2::GlobalImportOp>();
        int memory = fallback(target.tables, "*", 0);
        for (auto global : handler->getParentOfType<ModuleOp>().getOps<ep2::GlobalOp>()) {
          if (imported && global.getName() == imported.getName()) {
            memory = getAccessOverhead(global);
            break;
          }
        }
        ns += memory;
      }
      latency = std::min<int64_t>(INT_MAX / 4, latency + ns);
    });
    return std::max<int64_t>(latency, 1);
  }
  int getCommunicationCost(std::vector<std::string> &, std::vector<std::string> &) override {
    return target.handoffCost;
  }
  int getLatencyTarget() override { return target.serviceTarget; }
  std::vector<std::string> getComputeUnits() override { return target.workers; }

  bool admits(const HandlerPipeline &pipeline) const {
    return !pipeline.empty() && pipeline.size() <= target.workers.size() &&
           pipeline.size() <= unsigned(target.stageLimit) && ownership(pipeline, target).has_value();
  }

  MappingResult getMapping(HandlerPipeline &pipeline) override {
    auto owners = sharedHandlers.empty() ? ownership(pipeline, target)
                                          : std::optional<SmallVector<StageOwnership>>(sharedOwners);
    if ((!sharedHandlers.empty() && pipeline.size() != 1) || !owners || pipeline.empty() || pipeline.size() > target.workers.size() ||
        pipeline.size() > unsigned(target.stageLimit))
      return {INT_MAX, 0, {}};

    UnitMap units;
    std::vector<int> service;
    for (size_t i = 0; i < pipeline.size(); ++i) {
      units[i].push_back(target.workers[i]);
      if (sharedHandlers.empty()) {
        service.push_back(getLatency(pipeline[i]));
      } else {
        int64_t work = 0;
        for (auto handler : sharedHandlers)
          work += getLatency(handler);
        service.push_back(std::min<int64_t>(work, INT_MAX / 4));
      }
    }
    for (size_t i = 0; i + 1 < pipeline.size(); ++i)
      service[i] += getCommunicationCost(units[i], units[i + 1]);
    // the public mapper visits stages in order while adding replicas. Reserve
    // one legal worker per stage first so scarce cores cannot leave empty stages
    size_t next = pipeline.size();
    for (size_t i = 0; i < pipeline.size(); ++i) {
      while (next < target.workers.size() && (*owners)[i].replicable &&
             service[i] > int64_t(getLatencyTarget()) * int64_t(units[i].size()))
        units[i].push_back(target.workers[next++]);
    }
    int peak = 0;
    size_t bottleneck = 0;
    for (size_t i = 0; i < pipeline.size(); ++i) {
      int replicas = units[i].size();
      int estimate = (service[i] + replicas - 1) / replicas;
      if (estimate > peak) {
        peak = estimate;
        bottleneck = i;
      }
    }
    // the software backends bind consecutive role IDs to a stage
    size_t role = 0;
    for (auto &[index, group] : units)
      for (auto &worker : group)
        worker = target.workers[role++];
    return {peak, int(bottleneck), std::move(units)};
  }
};

int generation(ep2::FuncOp function) {
  if (auto tag = function->getAttrOfType<IntegerAttr>("generationIndex"))
    return tag.getInt();
  return 1;
}

bool supportsReplayHandoffs(HandlerPipeline &pipeline, const Target &target) {
  for (auto [index, stage] : llvm::enumerate(pipeline)) {
    auto event = nfchain::linearBufferEvent(stage, [&](StringRef callee) {
      return target.readOnlyCalls.contains(callee);
    });
    if (!event) {
      llvm::errs() << "Arm rejected an upstream cut because " << stage.getName()
                   << " does not carry one live packet buffer into its outgoing event\n";
      return false;
    }
    if (index + 1 == pipeline.size())
      break;
    auto consumer = pipeline[index + 1];
    if (!consumer.getBody().hasOneBlock())
      return false;
    auto fields = event.getElementTypes();
    if (!fields.empty() && isa<ep2::AtomType>(fields.front()))
      fields = fields.drop_front();
    auto inputs = consumer.getBody().front().getArgumentTypes();
    if (!llvm::equal(fields, inputs) || llvm::any_of(fields, [](Type field) {
          return !isa<ep2::BufferType>(field) && !field.isInteger(8) &&
                 !field.isInteger(16) && !field.isInteger(32) && !field.isInteger(64);
        })) {
      llvm::errs() << "Arm rejected a cut with an unsupported typed replay handoff\n";
      return false;
    }
  }
  return true;
}

class ArmCuts final : public PipelineCutExplorer {
  // replay the same cut sequence across processes for staged selection
  static constexpr std::mt19937::result_type tableCutSeed = 589;
  ArmModel &model;
  BottleneckExplorer upstream;
  bool inspectCuts;
  std::mt19937 cutRandom{tableCutSeed};

public:
  ArmCuts(ArmModel &model, bool inspectCuts) : model(model), inspectCuts(inspectCuts) {}
  std::vector<HandlerPipeline> next(HandlerPipeline &current, int index) override {
    if (!model.sharedHandlers.empty() || current.size() == model.target.workers.size() ||
        current.size() == unsigned(model.target.stageLimit))
      return {};
    auto stage = current[index];
    if (!stage.getBody().hasOneBlock() ||
        llvm::any_of(stage.getBody().front(), [](Operation &op) { return op.getNumRegions() != 0; })) {
      llvm::errs() << "Arm cuts require straight-line replay stages\n";
      return {};
    }
    auto admits = [&](HandlerPipeline &proposal) {
      // the stock table cut returns a DenseMap traversal. Its splitter assigns
      // the source even and sink odd generation IDs for each replacement
      if (proposal.size() != current.size() + 1)
        return false;
      auto first = proposal.begin() + index;
      auto second = first + 1;
      if (generation(*first) > generation(*second))
        std::iter_swap(first, second);
      if (generation(*first) != 2 * generation(stage) ||
          generation(*second) != 2 * generation(stage) + 1 || !model.admits(proposal)) {
        llvm::errs() << "Arm rejected an upstream cut with unsupported order or state ownership\n";
        return false;
      }
      return supportsReplayHandoffs(proposal, model.target);
    };
    if (inspectCuts) {
      auto expectedUpdates = tableUpdateOrder(current, model.target);
      return upstream.next(current, index, [&](HandlerPipeline &proposal) {
        if (!admits(proposal))
          return false;
        if (tableUpdateOrder(proposal, model.target) == expectedUpdates)
          return true;
        llvm::errs() << "Arm rejected a cut because the table update order changed\n";
        return false;
      }, &cutRandom);
    }

    for (auto &proposal : upstream.next(current, index))
      if (admits(proposal))
        llvm::errs() << "Arm rejected a cut without a verified multi-stage replay binding\n";
    return {};
  }
};

class ArmMapper final : public PipelineMapper {
public:
  explicit ArmMapper(std::unique_ptr<ArmModel> model)
      : PipelineMapper(std::move(model)) {
    mappingResult.latency = INT_MAX;
  }

  ~ArmMapper() {
    // the pinned SDK's abstract PerformanceModel lacks a virtual destructor
    delete static_cast<ArmModel *>(performanceModel.release());
  }
};

std::error_code writeModule(ModuleOp module, StringRef path,
                            llvm::sys::fs::CreationDisposition disposition) {
  std::error_code error;
  llvm::raw_fd_ostream output(path, error, disposition);
  if (error)
    return error;
  module.print(output);
  output << '\n';
  output.close();
  error = output.error();
  output.clear_error();
  return error;
}

int fail(StringRef why) {
  llvm::errs() << "alkali-map-arm failed with " << why << '\n';
  return 1;
}
} // namespace

int main(int argc, char **argv) {
  bool hasUnassigned = argc == 7 && StringRef(argv[4]) == "--inspect-cuts" &&
                       StringRef(argv[5]) == "--unassigned-output";
  bool inspectCuts = hasUnassigned || (argc == 5 && StringRef(argv[4]) == "--inspect-cuts");
  bool hasDomain = argc == 6 && StringRef(argv[4]) == "--owner-domain";
  if (argc != 4 && !inspectCuts && !hasDomain)
    return fail("Run alkali-map-arm with INPUT.mlir TARGET.json MAPPED.mlir "
                "[--inspect-cuts [--unassigned-output FILE] | --owner-domain FILE]");
  if (hasUnassigned && (StringRef(argv[6]).empty() || StringRef(argv[6]) == "-"))
    return fail("unassigned output requires a new file path");
  auto target = loadTarget(argv[2]);
  if (!target)
    return fail("invalid Arm target specification");
  DialectRegistry registry;
  registry.insert<ep2::EP2Dialect, arith::ArithDialect, cf::ControlFlowDialect, scf::SCFDialect>();
  MLIRContext context(registry);
  auto module = parseSourceFile<ModuleOp>(argv[1], &context);
  if (!module)
    return fail("invalid pre-layout MLIR");
  HandlerPipeline root;
  bool invalid = false;
  module->walk([&](ep2::FuncOp handler) {
    auto type = handler->getAttrOfType<StringAttr>("type");
    if (!type) {
      invalid = true;
      return;
    }
    if (!handler.isExtern() && type.getValue() == "handler") {
      root.push_back(handler);
      invalid |= handler.getBody().empty() || handler->hasAttr("instances") ||
                 handler->hasAttr("generationIndex");
    }
  });
  if (invalid || root.empty() || (!hasDomain && root.size() != 1))
    return fail("expected unplaced ingress with one handler or a verified owner domain");
  auto model = std::make_unique<ArmModel>(std::move(*target));
  if (hasDomain) {
    auto domain = loadDomain(argv[5], argv[1]);
    if (!domain)
      return fail("invalid owner domain or source fingerprint");
    auto group = coResidentOwnership(root, model->target, *domain);
    if (!group)
      return fail("cannot bind the owner domain to exact EP2 keys and handlers");
    model->sharedHandlers = root;
    model->sharedOwners = std::move(*group);
  } else if (!model->admits(root)) {
    return fail("cannot prove source state ownership");
  }
  ArmCuts cuts(*model, inspectCuts);
  const Target &profile = model->target;
  const auto *modelPtr = model.get();
  ArmMapper mapper(std::move(model));
  optimizationLoop(root.front(), mapper, cuts);
  if (mapper.functions.empty())
    return fail("no feasible Arm placement");
  auto selectedFunctions = hasDomain ? root : mapper.functions;
  if (hasDomain) {
    // the upstream loop maps one ingress. Its domain cost represented every
    // co-resident handler, so materialize the same owner roles on each
    OpBuilder builder(*module);
    auto workerNames = llvm::map_to_vector(mapper.mappingResult.unitMap[0],
                                           [](const std::string &name) { return StringRef(name); });
    for (auto handler : root)
      handler->setAttr("instances", builder.getStrArrayAttr(workerNames));
  } else {
    mapper.finalize(*module);
  }
  if (failed(mlir::verify(*module)))
    return fail("upstream mapping produced invalid IR");
  if (auto error = writeModule(*module, argv[3], llvm::sys::fs::CD_CreateAlways))
    return fail("cannot write mapped MLIR due to " + error.message());
  if (hasUnassigned) {
    for (auto handler : selectedFunctions)
      handler->removeAttr("instances");
    if (auto error = writeModule(*module, argv[6], llvm::sys::fs::CD_CreateNew))
      return fail("cannot write unassigned MLIR due to " + error.message());
  }

  json::Array stages;
  auto owners = hasDomain ? std::optional<SmallVector<StageOwnership>>(modelPtr->sharedOwners)
                          : ownership(mapper.functions, profile);
  for (auto [i, function] : llvm::enumerate(selectedFunctions)) {
    json::Array workers, tables;
    for (auto &worker : mapper.mappingResult.unitMap[hasDomain ? 0 : i])
      workers.push_back(worker);
    for (auto &table : (*owners)[i].writable)
      tables.push_back(table);
    auto event = function->getAttrOfType<StringAttr>("event");
    auto &key = (*owners)[i].keyArgument;
    stages.push_back(json::Object{{"symbol", function.getName().str()},
        {"event", event ? event.getValue().str() : ""}, {"generation", generation(function)},
        {"workers", std::move(workers)}, {"writable_tables", std::move(tables)},
        {"key_argument", key ? json::Value(*key) : json::Value(nullptr)}});
  }
  json::Object report{{"schema", "alkali-arm-mapping-v1"},
      {"latency_ns", mapper.mappingResult.latency},
      {"bottleneck", mapper.mappingResult.bottleneckIndex}, {"stages", std::move(stages)}};
  if (hasDomain)
    report["co_resident"] = true;
  llvm::outs() << llvm::formatv("{0:2}\n", json::Value(std::move(report)));
  return 0;
}
