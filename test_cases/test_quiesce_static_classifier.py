"""Consolidated static call-graph, scope, alias, and quiesce classifier tests.

Consolidates 36 single-topic AST microtest modules (23 ``test_h_*.py`` and
13 ``test_new_*.py``; 96 test methods total; AST-only, never executing synthetic
writer bodies) into one shared table-driven module for WP-0 (3111-TEST-SLIM):

  01. test_h_aliased_receiver_escape ->
      ReceiverEscapeAndHandoffClassifierTests.{
        test_known_local_helper_data_write_preserves_original_dispatch,
        test_setattr_name_alias_cannot_borrow_original_instance_method}
  02. test_h_comprehension_receiver_dependency ->
      ContainerReceiverWrapperClassifierTests.{
        test_literal_comprehension_iter_whole_receiver_must_refuse,
        test_literal_comprehension_data_field_does_not_become_whole_receiver,
        test_actual_feedback_comprehension_iter_refuses_with_runtime_original_present}
  03. test_h_enter_formal_identity ->
      ReceiverDispatchProofClassifierTests.
        test_rebinding_enter_formal_cannot_borrow_the_original_manager_receiver
  04. test_h_expression_container_wrappers ->
      ContainerReceiverWrapperClassifierTests.{
        test_whole_receiver_explicit_wrappers_refuse_unknown_handoff,
        test_corresponding_data_wrappers_keep_original_definition_and_edges,
        test_original_call_proven_data_results_and_wrappers_keep_original_edges,
        test_actual_feedback_same_wrappers_refuse_with_original_runtime_present}
  05. test_h_finite_receiver_attributes ->
      ReceiverDispatchProofClassifierTests.{
        test_literal_data_only_fields_preserve_original_method,
        test_finite_method_or_special_namespace_member_still_refuses}
  06. test_h_graph_local_scope_memo ->
      GraphScopeMemoAndEpochClassifierTests.{
        test_each_original_scope_is_derived_once_per_graph_and_again_next_graph,
        test_same_ast_new_graph_rejects_a_new_literal_receiver_mutation,
        test_colliding_owner_labels_and_actual_callsite_edges_remain_original,
        test_same_module_and_function_pass_to_write_recomputes_parameter_summary,
        test_same_module_and_function_write_to_pass_drops_parameter_taint,
        test_scanner_then_original_ordering_sees_new_write_in_same_ast,
        test_scanner_then_original_ordering_drops_removed_write_in_same_ast,
        test_editing_first_returned_set_cannot_change_later_summary,
        test_deleting_key_from_cache_hit_return_cannot_change_later_summary,
        test_edited_returned_data_cannot_hide_writer_from_original_ordering,
        test_supported_ffi_retains_original_call_across_empty_schema_metadata,
        test_ffi_source_or_path_drift_withdraws_certificate,
        test_original_source_pair_roles_survive_empty_schema_metadata,
        test_each_source_endpoint_content_drift_is_refused}
  07. test_h_literal_container_update_forms ->
      ContainerReceiverWrapperClassifierTests.{
        test_whole_receiver_literal_augassign_and_namedexpr_are_refused,
        test_same_forms_with_only_data_field_preserve_original_edges,
        test_actual_feedback_receiver_same_forms_refuse_with_runtime_original_present}
  08. test_h_nested_receiver_escape ->
      ContainerReceiverWrapperClassifierTests.{
        test_direct_container_and_expansion_cannot_preserve_receiver_certificate,
        test_stored_container_and_helper_containment_remain_fail_closed,
        test_data_field_container_does_not_escape_the_whole_receiver,
        test_actual_feedback_receiver_containment_is_rejected_with_runtime_source_present}
  09. test_h_owned_attribute_destination ->
      OwnedGraphAndSinkClassifierTests.{
        test_same_owner_attribute_reaches_real_replace,
        test_same_basename_other_owner_and_other_field_do_not_inherit,
        test_transitive_same_owner_fields_are_order_independent,
        test_actual_feedback_commit_destination_not_only_old_open_summary}
  10. test_h_owned_call_graph ->
      OwnedGraphAndSinkClassifierTests.{
        test_context_manager_entry_and_exit_reach_original_methods,
        test_unrelated_bound_method_cannot_borrow_module_function,
        test_actual_feedback_entry_reaches_real_snapshot_and_commit}
  11. test_h_owned_collision_consumers ->
      OwnedGraphAndSinkClassifierTests.{
        test_correct_writer_collision_preserves_qualified_original_sink,
        test_discovered_collision_sink_before_stop_is_rejected,
        test_discovered_collision_sink_after_stop_remains_supported}
  12. test_h_owned_dispatch_boundaries ->
      ReceiverDispatchProofClassifierTests.{
        test_rebound_callback_formal_does_not_invoke_original_argument,
        test_class_method_rebinding_does_not_invoke_original_method,
        test_metaclass_dispatch_is_not_plain_constructor_evidence,
        test_foreign_enter_result_is_not_the_manager_receiver}
  13. test_h_owned_entry_projection ->
      OwnedGraphAndSinkClassifierTests.{
        test_original_bound_writer_adds_its_actual_module_entry,
        test_unrelated_same_named_method_cannot_supply_entry_coverage}
  14. test_h_owned_graph_definition_index ->
      OwnedGraphAndSinkClassifierTests.
        test_invoked_nested_definition_is_original_not_module_function
  15. test_h_owned_order_phases ->
      QuiesceOrderingAndProvenanceClassifierTests.{
        test_exit_write_before_later_stop_is_rejected,
        test_exit_write_after_stop_in_body_is_allowed,
        test_unused_nested_stop_cannot_authorize_later_write,
        test_foreign_stop_cannot_borrow_module_stop_identity,
        test_return_exit_cannot_borrow_unreachable_later_stop,
        test_enter_write_cannot_borrow_stop_in_body}
  16. test_h_owned_receiver_proof_boundaries ->
      ReceiverDispatchProofClassifierTests.{
        test_complete_self_return_and_nonmethod_data_field_keep_original_receiver,
        test_instance_dispatch_replacement_does_not_borrow_the_original_method,
        test_partial_self_returns_do_not_prove_all_normal_enter_results,
        test_namespace_escape_cannot_preserve_a_method_dispatch_certificate}
  17. test_h_owned_scope_phase_boundaries ->
      QuiesceOrderingAndProvenanceClassifierTests.{
        test_unused_lambda_stop_does_not_authorize_context_exit_write,
        test_exception_exit_cannot_borrow_unreachable_later_stop}
  18. test_h_owned_stop_provenance ->
      QuiesceOrderingAndProvenanceClassifierTests.{
        test_bound_stop_keeps_original_argparse_terminal_guard,
        test_unbound_stop_name_is_not_a_trusted_quiesce}
  19. test_h_quiesce_census_sources ->
      QuiesceOrderingAndProvenanceClassifierTests.
        test_evidence_copy_is_not_source_but_tracked_extra_caller_still_fails
  20. test_h_same_interpreter_cache ->
      AliasClosureAndCacheClassifierTests.{
        test_unknown_cache_shape_still_refuses_and_preserves_original_slot,
        test_existing_set_identity_and_members_survive_original_consumer,
        test_real_predecessor_then_original_complete_consumer_in_one_interpreter}
  21. test_h_special_receiver_namespace ->
      ReceiverDispatchProofClassifierTests.{
        test_normal_instance_data_field_preserves_original_method,
        test_special_namespace_replacement_cannot_borrow_original_method}
  22. test_h_static_receiver_scope ->
      ReceiverEscapeAndHandoffClassifierTests.{
        test_static_fd_parameter_cannot_be_misclassified_as_instance,
        test_plain_method_receiver_still_refuses_unknown_escape}
  23. test_h_two_hop_receiver_handoff ->
      ReceiverEscapeAndHandoffClassifierTests.{
        test_known_two_hop_data_only_helpers_preserve_all_original_edges,
        test_known_helper_forwarding_receiver_to_unknown_alias_cannot_preserve_dispatch}
  24. test_new_current679d_alias_fixedpoint ->
      AliasClosureAndCacheClassifierTests.{
        test_identical_canonical_assignments_reach_literal_fixed_point,
        test_conflicting_canonicals_finish_without_unique_exact_alias}
  25. test_new_owned_directive_boundaries ->
      LexicalScopeAndFlowConsumerClassifierTests.{
        test_nonlocal_nearest_benign_binding_blocks_farther_mutator,
        test_global_benign_module_binding_blocks_enclosing_mutator}
  26. test_new_owned_function_identity_consumer ->
      LexicalScopeAndFlowConsumerClassifierTests.{
        test_class_method_does_not_overwrite_original_module_function,
        test_colliding_class_writer_still_reaches_real_failclosed_consumer}
  27. test_new_owned_nested_global_regression ->
      LexicalScopeAndFlowConsumerClassifierTests.
        test_nested_global_caller_cannot_lose_original_module_mutator
  28. test_new_owned_parameter_flow_regression ->
      LexicalScopeAndFlowConsumerClassifierTests.{
        test_nested_parameter_writer_keeps_governed_caller_or_holds,
        test_module_parameter_writer_survives_same_named_class_method}
  29. test_new_owned_return_boundaries ->
      LexicalScopeAndFlowConsumerClassifierTests.{
        test_unrelated_owner_return_cannot_taint_local_benign_resolver,
        test_unused_governed_return_cannot_taint_independent_staging_target}
  30. test_new_owned_return_flow_regression ->
      LexicalScopeAndFlowConsumerClassifierTests.{
        test_module_resolver_preserves_governed_writer_control,
        test_nested_resolver_cannot_hide_governed_writer}
  31. test_new_owned_routing_use_and_chain_boundaries ->
      LexicalScopeAndFlowConsumerClassifierTests.{
        test_unused_declared_return_cannot_route_before_destination_use,
        test_nonlocal_through_global_must_be_unsupported_ast_hold}
  32. test_new_owned_scope_directive_regression ->
      LexicalScopeAndFlowConsumerClassifierTests.{
        test_global_module_mutator_keeps_governed_caller_control,
        test_nonlocal_owned_mutator_cannot_become_empty_safe}
  33. test_new_owned_source_scope_boundaries ->
      LexicalScopeAndFlowConsumerClassifierTests.{
        test_unrelated_owner_mutator_cannot_taint_unique_local_benign_helper,
        test_actual_scope_repeated_mutating_definition_cannot_be_empty_safe}
  34. test_new_scanner_classifier_conflict_writer ->
      AliasClosureAndCacheClassifierTests.
        test_governed_conflicting_alias_cannot_disappear_before_real_classifier
  35. test_new_uninstrumented_alias_finite_closure ->
      AliasClosureAndCacheClassifierTests.
        test_finite_alias_closure_and_inherited_conflict_without_dict_double
  36. test_new_unknown_formal_callee ->
      LexicalScopeAndFlowConsumerClassifierTests.
        test_unknown_formal_governed_call_cannot_be_empty_safe
"""

from __future__ import annotations

import ast
import io
from pathlib import Path
import subprocess
import tempfile
import types
import unittest
from unittest import mock

from test_cases import test_monitor_writer_quiesce_workflow as SUBJECT


_MISSING = object()
_REAL_DICT = dict


class SourceAdmissionHold(RuntimeError):
    """Raised when a required analyzer premise or cache restoration fails."""


class _BoundedIterationStop(BaseException):
    pass


def _reachable_from(graph: dict[str, set[str]], root: str = "main") -> set[str]:
    reached = {root}
    pending = [root]
    while pending:
        for target in graph.get(pending.pop(), ()):
            if target not in reached:
                reached.add(target)
                pending.append(target)
    return reached


def _labels_for_definitions(
    case: unittest.TestCase,
    graph,
    definitions: dict[str, ast.AST],
) -> dict[str, str]:
    labels: dict[str, str] = {}
    for role, definition in definitions.items():
        matches = [name for name, node in graph.definitions.items() if node is definition]
        case.assertEqual(1, len(matches), f"expected unique owned label for {role}")
        labels[role] = matches[0]
    return labels


def _error_from_original_function(error: BaseException, function) -> bool:
    tb = error.__traceback__
    while tb is not None:
        if (
            tb.tb_frame.f_code is function.__code__
            and tb.tb_frame.f_globals is function.__globals__
        ):
            return True
        tb = tb.tb_next
    return False


def _require_subject_functions(*names: str):
    if type(SUBJECT) is not types.ModuleType:
        raise SourceAdmissionHold("complete canonical analyzer missing")
    for name in names:
        fn = SUBJECT.__dict__.get(name)
        if type(fn) is not types.FunctionType or fn.__globals__ is not SUBJECT.__dict__:
            raise SourceAdmissionHold(f"original existing API/globals missing: {name}")
    return SUBJECT


def _inject_feedback_transaction_probe(
    case: unittest.TestCase,
    statements_template: str,
    *,
    reserved_locals: tuple[str, ...] = (),
    remap_handoff: bool = False,
) -> ast.Module:
    root = Path(SUBJECT.ROOT)
    runtime = ast.parse((root / "tools/ztp_service_runtime.py").read_text(encoding="utf-8"))
    case.assertIn("stop_native_ztp_monitors", SUBJECT.production_functions(runtime))
    feedback = ast.parse((root / "ztp/optimize/feedback.py").read_text(encoding="utf-8"))
    main = SUBJECT.production_functions(feedback)["main"]
    if reserved_locals:
        case.assertFalse(
            any(
                isinstance(node, ast.Name) and node.id in set(reserved_locals)
                for node in ast.walk(main)
            ),
            "independent literal mutation locals must not capture existing bindings",
        )
    sites = []
    for node in ast.walk(main):
        if not isinstance(node, ast.With):
            continue
        for item in node.items:
            call = item.context_expr
            if (
                isinstance(call, ast.Call)
                and isinstance(call.func, ast.Name)
                and call.func.id == "GlobalWritebackTransaction"
                and isinstance(item.optional_vars, ast.Name)
            ):
                sites.append((node, item.optional_vars.id))
    case.assertEqual(1, len(sites), "use the actual original transaction with-as site")
    block, receiver_name = sites[0]
    additions = ast.parse(statements_template)

    class _BindOriginalReceiver(ast.NodeTransformer):
        def visit_Name(self, node: ast.Name):
            if node.id == "SOURCE_RECEIVER":
                return ast.copy_location(ast.Name(id=receiver_name, ctx=node.ctx), node)
            if remap_handoff and node.id == "handoff":
                return ast.copy_location(
                    ast.Name(id="unproved_receiver_handoff", ctx=node.ctx), node,
                )
            return node

    additions = _BindOriginalReceiver().visit(additions)
    block.body[0:0] = additions.body
    return feedback


def _consume_isolated_literal(
    source: str,
    relative: str,
    label: str,
    *,
    trigger_sinks: set[str] | None = None,
    require_nonempty_outcome: bool = False,
) -> dict[str, object]:
    subject = _require_subject_functions(
        "literal_governed_mutation_sinks",
        "generic_mutation_parameter_summaries",
        "_assert_governed_writer_is_classified",
    )
    tree = ast.parse(source, filename=f"<quiesce-static-{label}>")
    if any(
        isinstance(node, ast.Constant)
        and type(node.value) is str
        and node.value.endswith(".py")
        for node in ast.walk(tree)
    ):
        raise SourceAdmissionHold("independent no-script-literal cache premise absent")

    original_cache = subject._GOVERNED_SCRIPT_BASENAMES
    if original_cache is not None and type(original_cache) is not set:
        raise SourceAdmissionHold("unknown original delegated cache")
    original_members = frozenset(original_cache) if original_cache is not None else None
    weak = subject._GENERIC_MUTATION_SUMMARY_CACHE
    weak_items = tuple(weak.items())
    literal_cache: set[str] = set()
    result = None
    outcome = "POTENTIAL_WRITER_LOST" if require_nonempty_outcome else "EMPTY"
    classifier_called = False
    classifier_error = False
    unresolved = False
    try:
        subject._GOVERNED_SCRIPT_BASENAMES = literal_cache
        try:
            result = subject.literal_governed_mutation_sinks(tree, relative)
        except AssertionError as error:
            if not (
                error.args
                and type(error.args[0]) is str
                and error.args[0].startswith("WDISC_UNRESOLVED:")
                and _error_from_original_function(error, subject.literal_governed_mutation_sinks)
            ):
                raise
            unresolved = True
            outcome = "HOLD"
        else:
            if type(result) is not set:
                raise SourceAdmissionHold("unknown original scanner result shape")
            if result and not require_nonempty_outcome:
                outcome = "OTHER_POTENTIAL"
            matched = bool(result) if trigger_sinks is None else bool(result & trigger_sinks)
            if matched:
                classifier_called = True
                try:
                    subject._assert_governed_writer_is_classified(
                        relative, result, set(), {},
                    )
                except AssertionError as error:
                    if not _error_from_original_function(
                        error, subject._assert_governed_writer_is_classified,
                    ):
                        raise SourceAdmissionHold("foreign classifier rejection") from error
                    classifier_error = True
                    outcome = "HOLD"
                else:
                    outcome = "UNLISTED_WRITER_WAS_CLASSIFIED"
    finally:
        current = subject._GOVERNED_SCRIPT_BASENAMES
        if current is literal_cache:
            subject._GOVERNED_SCRIPT_BASENAMES = original_cache
        elif current is not original_cache:
            raise SourceAdmissionHold("foreign cache slot; do not overwrite")
        if subject._GOVERNED_SCRIPT_BASENAMES is not original_cache:
            raise SourceAdmissionHold("original cache restoration unknown")
        if original_cache is not None and frozenset(original_cache) != original_members:
            raise SourceAdmissionHold("original cache members changed")
        if subject._GENERIC_MUTATION_SUMMARY_CACHE is not weak or tuple(weak.items()) != weak_items:
            raise SourceAdmissionHold("nonNone source weak cache changed")
    return {
        "label": label,
        "outcome": outcome,
        "discovered": sorted(result) if type(result) is set else None,
        "classifier_called": classifier_called,
        "original_classifier_error": classifier_error,
        "original_scanner_unresolved": unresolved,
        "cache_restored": True,
    }


# ---------------------------------------------------------------------------
# 1. Receiver escape, static scope, and two-hop handoff (#01, #22, #23)
# ---------------------------------------------------------------------------

class ReceiverEscapeAndHandoffClassifierTests(unittest.TestCase):
    def test_known_local_helper_data_write_preserves_original_dispatch(self):
        tree = ast.parse(
            "class Transaction:\n"
            "    def commit(self):\n"
            "        return None\n"
            "def set_ready(instance):\n"
            "    instance.ready = True\n"
            "def main():\n"
            "    tx = Transaction()\n"
            "    set_ready(tx)\n"
            "    tx.commit()\n"
        )
        graph = SUBJECT.local_call_graph(tree)
        self.assertIn("main", graph)
        reached = _reachable_from(graph)
        labels = _labels_for_definitions(
            self, graph, {"commit": tree.body[0].body[0], "set_ready": tree.body[1]},
        )
        for label in labels.values():
            self.assertIn(label, reached)

    def test_setattr_name_alias_cannot_borrow_original_instance_method(self):
        tree = ast.parse(
            "class Transaction:\n"
            "    def commit(self):\n"
            "        return None\n"
            "def innocent():\n"
            "    return None\n"
            "def main():\n"
            "    write = setattr\n"
            "    tx = Transaction()\n"
            "    write(tx, 'commit', innocent)\n"
            "    tx.commit()\n"
        )
        try:
            graph = SUBJECT.local_call_graph(tree)
        except AssertionError as error:
            self.assertTrue(str(error).startswith("WDISC_UNRESOLVED"), str(error))
            return
        self.assertIn("main", graph)
        labels = _labels_for_definitions(
            self, graph, {"original": tree.body[0].body[0], "actual": tree.body[1]},
        )
        reached = _reachable_from(graph)
        self.assertNotIn(labels["original"], reached)
        self.assertIn(labels["actual"], reached)

    def test_static_fd_parameter_cannot_be_misclassified_as_instance(self):
        tree = ast.parse(
            "import os\n"
            "class Transaction:\n"
            "    @staticmethod\n"
            "    def write_fd(descriptor, data):\n"
            "        os.write(descriptor, data)\n"
            "    def commit(self):\n"
            "        self.write_fd(17, b'data')\n"
            "def main():\n"
            "    tx = Transaction()\n"
            "    tx.commit()\n"
        )
        graph = SUBJECT.local_call_graph(tree)
        self.assertIn("commit", graph["main"])
        self.assertIs(tree.body[1].body[1], graph.definitions["commit"])

    def test_plain_method_receiver_still_refuses_unknown_escape(self):
        tree = ast.parse(
            "class Transaction:\n"
            "    def unsafe(self):\n"
            "        unknown(self)\n"
            "    def commit(self):\n"
            "        return None\n"
            "def main():\n"
            "    tx = Transaction()\n"
            "    tx.unsafe()\n"
            "    tx.commit()\n"
        )
        with self.assertRaisesRegex(AssertionError, "^WDISC_UNRESOLVED"):
            SUBJECT.local_call_graph(tree)

    def test_known_two_hop_data_only_helpers_preserve_all_original_edges(self):
        tree = ast.parse(
            "class Transaction:\n"
            "    def commit(self):\n"
            "        return None\n"
            "def set_ready(instance):\n"
            "    instance.ready = True\n"
            "def handoff(instance):\n"
            "    set_ready(instance)\n"
            "def main():\n"
            "    tx = Transaction()\n"
            "    handoff(tx)\n"
            "    tx.commit()\n"
        )
        graph = SUBJECT.local_call_graph(tree)
        self.assertIn("main", graph)
        labels = _labels_for_definitions(
            self,
            graph,
            {
                "commit": tree.body[0].body[0],
                "set_ready": tree.body[1],
                "handoff": tree.body[2],
            },
        )
        reached = _reachable_from(graph)
        for label in labels.values():
            self.assertIn(label, reached)
        self.assertIn(labels["handoff"], graph["main"])
        self.assertIn(labels["set_ready"], graph[labels["handoff"]])
        self.assertIn(labels["commit"], graph["main"])

    def test_known_helper_forwarding_receiver_to_unknown_alias_cannot_preserve_dispatch(self):
        tree = ast.parse(
            "class Transaction:\n"
            "    def commit(self):\n"
            "        return None\n"
            "def innocent():\n"
            "    return None\n"
            "def handoff(instance):\n"
            "    route = setattr\n"
            "    route(instance, 'commit', innocent)\n"
            "def main():\n"
            "    tx = Transaction()\n"
            "    handoff(tx)\n"
            "    tx.commit()\n"
        )
        try:
            graph = SUBJECT.local_call_graph(tree)
        except AssertionError as error:
            self.assertTrue(str(error).startswith("WDISC_UNRESOLVED"), str(error))
            return
        self.assertIn("main", graph)
        labels = _labels_for_definitions(
            self,
            graph,
            {
                "commit": tree.body[0].body[0],
                "innocent": tree.body[1],
                "handoff": tree.body[2],
            },
        )
        reached = _reachable_from(graph)
        self.assertIn(labels["handoff"], graph["main"])
        self.assertIn(labels["handoff"], reached)
        self.assertNotIn(labels["commit"], reached)
        self.assertIn(labels["innocent"], reached)


# ---------------------------------------------------------------------------
# 2. Container, comprehension, augassign/namedexpr, and wrapper escapes
#    (#02, #04, #07, #08)
# ---------------------------------------------------------------------------

_CONTAINER_PRELUDE = (
    "class Transaction:\n"
    "    ready = True\n"
    "    def commit(self):\n"
    "        return None\n"
    "def handoff(payload):\n"
    "    return None\n"
)

_EXPRESSION_WRAPPER_FORMS = (
    ("direct-concatenation", "handoff([SOURCE_RECEIVER] + [])\n"),
    ("direct-conditional", "handoff([SOURCE_RECEIVER] if _h_expr_ready else [])\n"),
    (
        "stored-concatenation",
        "_h_expr_container = ([SOURCE_RECEIVER] + [])\nhandoff(_h_expr_container)\n",
    ),
)

_LITERAL_UPDATE_WHOLE_FORMS = (
    ("augassign", "    payload = []\n    payload += [tx]\n    handoff(payload)\n"),
    ("namedexpr", "    handoff(payload := [tx])\n"),
)

_LITERAL_UPDATE_DATA_FORMS = (
    ("augassign", "    payload = []\n    payload += [tx.ready]\n    handoff(payload)\n"),
    ("namedexpr", "    handoff(payload := [tx.ready])\n"),
)


class ContainerReceiverWrapperClassifierTests(unittest.TestCase):
    def _assert_benign_handoff_and_commit_graph(self, tree: ast.Module) -> None:
        graph = SUBJECT.local_call_graph(tree)
        self.assertEqual(
            {"commit": set(), "handoff": set(), "main": {"handoff", "commit"}},
            dict(graph),
        )
        self.assertIs(tree.body[0].body[1], graph.definitions["commit"])
        self.assertIs(tree.body[1], graph.definitions["handoff"])
        self.assertIs(tree.body[2], graph.definitions["main"])
        return graph

    def test_literal_comprehension_iter_whole_receiver_must_refuse(self):
        tree = ast.parse(
            _CONTAINER_PRELUDE
            + "def main():\n    tx = Transaction()\n    handoff([item for item in [tx]])\n    tx.commit()\n"
        )
        with self.assertRaisesRegex(AssertionError, "^WDISC_UNRESOLVED:"):
            SUBJECT.local_call_graph(tree)

    def test_literal_comprehension_data_field_does_not_become_whole_receiver(self):
        tree = ast.parse(
            _CONTAINER_PRELUDE
            + "def main():\n    tx = Transaction()\n    handoff([item for item in [tx.ready]])\n    tx.commit()\n"
        )
        graph = self._assert_benign_handoff_and_commit_graph(tree)
        original_call = tree.body[2].body[1].value
        self.assertEqual({"handoff"}, graph.call_targets[original_call])

    def test_actual_feedback_comprehension_iter_refuses_with_runtime_original_present(self):
        feedback = _inject_feedback_transaction_probe(
            self,
            "unproved_receiver_handoff([_h_comp_item for _h_comp_item in [SOURCE_RECEIVER]])\n",
            reserved_locals=("_h_comp_item",),
        )
        with self.assertRaisesRegex(AssertionError, "^WDISC_UNRESOLVED:"):
            SUBJECT.local_call_graph(feedback)

    def test_whole_receiver_explicit_wrappers_refuse_unknown_handoff(self):
        for label, statements in _EXPRESSION_WRAPPER_FORMS:
            with self.subTest(form=label):
                body = "".join(
                    "    " + line + "\n"
                    for line in statements.replace("SOURCE_RECEIVER", "tx").splitlines()
                )
                tree = ast.parse(
                    _CONTAINER_PRELUDE
                    + "def main():\n    tx = Transaction()\n    _h_expr_ready = True\n"
                    + body
                    + "    tx.commit()\n"
                )
                with self.assertRaisesRegex(AssertionError, "^WDISC_UNRESOLVED:"):
                    SUBJECT.local_call_graph(tree)

    def test_corresponding_data_wrappers_keep_original_definition_and_edges(self):
        for label, statements in _EXPRESSION_WRAPPER_FORMS:
            with self.subTest(form=label):
                body = "".join(
                    "    " + line + "\n"
                    for line in statements.replace("SOURCE_RECEIVER", "tx.ready").splitlines()
                )
                tree = ast.parse(
                    _CONTAINER_PRELUDE
                    + "def main():\n    tx = Transaction()\n    _h_expr_ready = True\n"
                    + body
                    + "    tx.commit()\n"
                )
                self._assert_benign_handoff_and_commit_graph(tree)

    def test_original_call_proven_data_results_and_wrappers_keep_original_edges(self):
        cases = (
            ("id-result", "handoff(id(tx))\n"),
            ("getattr-result", "handoff(getattr(tx, 'ready'))\n"),
            ("id-concatenation", "handoff([id(tx)] + [])\n"),
            ("getattr-concatenation", "handoff([getattr(tx, 'ready')] + [])\n"),
            ("id-conditional", "handoff([id(tx)] if _h_expr_ready else [])\n"),
            ("getattr-conditional", "handoff([getattr(tx, 'ready')] if _h_expr_ready else [])\n"),
            ("id-stored", "_h_expr_container = [id(tx)] + []\nhandoff(_h_expr_container)\n"),
            (
                "getattr-stored",
                "_h_expr_container = [getattr(tx, 'ready')] + []\nhandoff(_h_expr_container)\n",
            ),
        )
        for label, statements in cases:
            with self.subTest(form=label):
                body = "".join("    " + line + "\n" for line in statements.splitlines())
                tree = ast.parse(
                    _CONTAINER_PRELUDE
                    + "def main():\n    tx = Transaction()\n    _h_expr_ready = True\n"
                    + body
                    + "    tx.commit()\n"
                )
                self._assert_benign_handoff_and_commit_graph(tree)

    def test_actual_feedback_same_wrappers_refuse_with_original_runtime_present(self):
        for label, statements in _EXPRESSION_WRAPPER_FORMS:
            with self.subTest(form=label):
                feedback = _inject_feedback_transaction_probe(
                    self,
                    "_h_expr_ready = True\n" + statements,
                    reserved_locals=("_h_expr_ready", "_h_expr_container"),
                    remap_handoff=True,
                )
                with self.assertRaisesRegex(AssertionError, "^WDISC_UNRESOLVED:"):
                    SUBJECT.local_call_graph(feedback)

    def test_whole_receiver_literal_augassign_and_namedexpr_are_refused(self):
        for label, statement in _LITERAL_UPDATE_WHOLE_FORMS:
            with self.subTest(form=label):
                tree = ast.parse(
                    _CONTAINER_PRELUDE
                    + "def main():\n    tx = Transaction()\n"
                    + statement
                    + "    tx.commit()\n"
                )
                with self.assertRaisesRegex(AssertionError, "^WDISC_UNRESOLVED:"):
                    SUBJECT.local_call_graph(tree)

    def test_same_forms_with_only_data_field_preserve_original_edges(self):
        for label, statement in _LITERAL_UPDATE_DATA_FORMS:
            with self.subTest(form=label):
                tree = ast.parse(
                    _CONTAINER_PRELUDE
                    + "def main():\n    tx = Transaction()\n"
                    + statement
                    + "    tx.commit()\n"
                )
                self._assert_benign_handoff_and_commit_graph(tree)

    def test_actual_feedback_receiver_same_forms_refuse_with_runtime_original_present(self):
        for label, literal in (
            (
                "augassign",
                "_h_literal_container_probe = []\n"
                "_h_literal_container_probe += [SOURCE_RECEIVER]\n"
                "unproved_receiver_handoff(_h_literal_container_probe)\n",
            ),
            (
                "namedexpr",
                "unproved_receiver_handoff(_h_literal_container_probe := [SOURCE_RECEIVER])\n",
            ),
        ):
            with self.subTest(form=label):
                feedback = _inject_feedback_transaction_probe(
                    self,
                    literal,
                    reserved_locals=("_h_literal_container_probe",),
                )
                with self.assertRaisesRegex(AssertionError, "^WDISC_UNRESOLVED:"):
                    SUBJECT.local_call_graph(feedback)

    def test_direct_container_and_expansion_cannot_preserve_receiver_certificate(self):
        prelude = (
            "import os\n"
            "class Transaction:\n"
            "    def commit(self):\n"
            "        os.unlink('01-global.yaml')\n"
            "def handoff(payload):\n"
            "    return None\n"
        )
        for spelling in ("[tx]", "(tx,)", "{'receiver': tx}", "*[tx]", "**{'payload': tx}"):
            with self.subTest(spelling=spelling):
                tree = ast.parse(
                    prelude
                    + f"def main():\n    tx = Transaction()\n    handoff({spelling})\n    tx.commit()\n"
                )
                with self.assertRaisesRegex(AssertionError, "^WDISC_UNRESOLVED:"):
                    SUBJECT.local_call_graph(tree)

    def test_stored_container_and_helper_containment_remain_fail_closed(self):
        prelude = (
            "import os\n"
            "class Transaction:\n"
            "    def commit(self):\n"
            "        os.unlink('01-global.yaml')\n"
            "def handoff(payload):\n"
            "    return None\n"
        )
        cases = (
            "def main():\n"
            "    tx = Transaction()\n"
            "    payload = [tx]\n"
            "    forwarded = payload\n"
            "    handoff(forwarded)\n"
            "    tx.commit()\n",
            "def forward(instance):\n"
            "    payload = (instance,)\n"
            "    handoff(payload)\n"
            "def main():\n"
            "    tx = Transaction()\n"
            "    forward(tx)\n"
            "    tx.commit()\n",
        )
        for source in cases:
            with self.subTest(source=source):
                with self.assertRaisesRegex(AssertionError, "^WDISC_UNRESOLVED:"):
                    SUBJECT.local_call_graph(ast.parse(prelude + source))

    def test_data_field_container_does_not_escape_the_whole_receiver(self):
        tree = ast.parse(
            "import os\n"
            "class Transaction:\n"
            "    def commit(self):\n"
            "        os.unlink('01-global.yaml')\n"
            "def handoff(payload):\n"
            "    return None\n"
            "def main():\n"
            "    tx = Transaction()\n"
            "    handoff([tx.ready])\n"
            "    tx.commit()\n"
        )
        graph = SUBJECT.local_call_graph(tree)
        self.assertEqual({"handoff", "commit"}, graph["main"])
        self.assertIs(tree.body[1].body[0], graph.definitions["commit"])

    def test_actual_feedback_receiver_containment_is_rejected_with_runtime_source_present(self):
        feedback = _inject_feedback_transaction_probe(
            self, "unproved_receiver_handoff([SOURCE_RECEIVER])\n",
        )
        with self.assertRaisesRegex(AssertionError, "^WDISC_UNRESOLVED:"):
            SUBJECT.local_call_graph(feedback)


# ---------------------------------------------------------------------------
# 3. Receiver dispatch proof, __enter__ formal identity, finite attributes,
#    special namespaces, and dispatch boundaries (#03, #05, #12, #16, #21)
# ---------------------------------------------------------------------------

_DISPATCH_TRANSACTION = (
    "class Transaction:\n"
    "    def __enter__(self):\n"
    "        return self\n"
    "    def __exit__(self, kind, error, traceback):\n"
    "        self.commit()\n"
    "    def commit(self):\n"
    "        return None\n"
)

_PROOF_BOUNDARY_TRANSACTION = (
    "class Transaction:\n"
    "    def __init__(self):\n"
    "        self.ready = False\n"
    "    def __enter__(self):\n"
    "        return self\n"
    "    def __exit__(self, kind, error, traceback):\n"
    "        pass\n"
    "    def commit(self):\n"
    "        return None\n"
    "def innocent():\n"
    "    return None\n"
)


class ReceiverDispatchProofClassifierTests(unittest.TestCase):
    @staticmethod
    def _finite_attr_source(fields: str) -> str:
        return (
            "class Transaction:\n"
            "    def commit(self):\n"
            "        return None\n"
            "    def close(self):\n"
            f"        for attribute in {fields}:\n"
            "            value = getattr(self, attribute)\n"
            "            if value is not None:\n"
            "                setattr(self, attribute, None)\n"
            "def main():\n"
            "    tx = Transaction()\n"
            "    tx.close()\n"
            "    tx.commit()\n"
        )

    def _assert_no_borrow(self, source: str, label: str) -> None:
        try:
            graph = SUBJECT.local_call_graph(ast.parse(source))
        except AssertionError as error:
            self.assertTrue(str(error).startswith("WDISC_UNRESOLVED"), str(error))
            return
        self.assertNotIn(label, _reachable_from(graph))

    @staticmethod
    def _original_commit(tree: ast.Module) -> ast.FunctionDef:
        owner = next(
            node for node in tree.body
            if isinstance(node, ast.ClassDef) and node.name == "Transaction"
        )
        return next(
            node for node in owner.body
            if isinstance(node, ast.FunctionDef) and node.name == "commit"
        )

    def _assert_no_original_commit_borrow(self, source: str) -> None:
        tree = ast.parse(source)
        try:
            graph = SUBJECT.local_call_graph(tree)
        except AssertionError as error:
            self.assertTrue(
                str(error).startswith("WDISC_UNRESOLVED"),
                "only explicit source-identity refusal qualifies: " + str(error),
            )
            return
        self.assertIn("main", graph)
        self.assertIn("commit", graph)
        self.assertIs(graph.definitions["commit"], self._original_commit(tree))
        self.assertNotIn(
            "commit",
            _reachable_from(graph),
            "FOREIGN_OR_UNPROVED_RECEIVER_BORROWED_ORIGINAL_COMMIT",
        )

    def test_rebinding_enter_formal_cannot_borrow_the_original_manager_receiver(self):
        for label, replacement in (("none-result", "None"), ("other-owner-result", "Other()")):
            source = (
                "class Other:\n"
                "    def commit(self):\n"
                "        return None\n"
                "class Transaction:\n"
                "    def __enter__(self):\n"
                f"        self = {replacement}\n"
                "        return self\n"
                "    def __exit__(self, kind, error, traceback):\n"
                "        pass\n"
                "    def commit(self):\n"
                "        return None\n"
                "def main():\n"
                "    with Transaction() as result:\n"
                "        result.commit()\n"
            )
            with self.subTest(case=label):
                tree = ast.parse(source)
                transaction = next(
                    node for node in tree.body
                    if isinstance(node, ast.ClassDef) and node.name == "Transaction"
                )
                other = next(
                    node for node in tree.body
                    if isinstance(node, ast.ClassDef) and node.name == "Other"
                )
                definitions = {
                    "original": next(
                        n for n in transaction.body
                        if isinstance(n, ast.FunctionDef) and n.name == "commit"
                    ),
                    "other": next(
                        n for n in other.body
                        if isinstance(n, ast.FunctionDef) and n.name == "commit"
                    ),
                    "enter": next(
                        n for n in transaction.body
                        if isinstance(n, ast.FunctionDef) and n.name == "__enter__"
                    ),
                    "exit": next(
                        n for n in transaction.body
                        if isinstance(n, ast.FunctionDef) and n.name == "__exit__"
                    ),
                }
                try:
                    graph = SUBJECT.local_call_graph(tree)
                except AssertionError as error:
                    self.assertTrue(str(error).startswith("WDISC_UNRESOLVED"), str(error))
                    continue
                self.assertIn("main", graph)
                labels = _labels_for_definitions(self, graph, definitions)
                reached = _reachable_from(graph)
                self.assertIn(labels["enter"], reached)
                self.assertIn(labels["exit"], reached)
                self.assertNotIn(labels["original"], reached)
                if label == "other-owner-result":
                    self.assertIn(labels["other"], reached)

    def test_literal_data_only_fields_preserve_original_method(self):
        tree = ast.parse(self._finite_attr_source("('_parent_fd', '_target_fd')"))
        graph = SUBJECT.local_call_graph(tree)
        labels = _labels_for_definitions(self, graph, {"commit": tree.body[0].body[0]})
        self.assertIn(labels["commit"], graph["main"])

    def test_finite_method_or_special_namespace_member_still_refuses(self):
        for fields in ("('_parent_fd', 'commit')", "('_target_fd', '__dict__')"):
            with self.subTest(fields=fields):
                with self.assertRaisesRegex(AssertionError, "^WDISC_UNRESOLVED"):
                    SUBJECT.local_call_graph(ast.parse(self._finite_attr_source(fields)))

    def test_rebound_callback_formal_does_not_invoke_original_argument(self):
        self._assert_no_borrow(
            "def writer():\n    return None\n"
            "def benign():\n    return None\n"
            "def helper(operation):\n    operation = benign\n    operation()\n"
            "def main():\n    helper(writer)\n",
            "writer",
        )

    def test_class_method_rebinding_does_not_invoke_original_method(self):
        self._assert_no_borrow(
            _DISPATCH_TRANSACTION
            + "def innocent(self):\n    return None\n"
            "Transaction.commit = innocent\n"
            "def main():\n    with Transaction():\n        pass\n",
            "commit",
        )

    def test_metaclass_dispatch_is_not_plain_constructor_evidence(self):
        source = _DISPATCH_TRANSACTION.replace(
            "class Transaction:", "class Transaction(metaclass=unknown_factory):",
        )
        self._assert_no_borrow(
            source + "def main():\n    with Transaction():\n        pass\n", "commit",
        )

    def test_foreign_enter_result_is_not_the_manager_receiver(self):
        source = _DISPATCH_TRANSACTION.replace(
            "        return self", "        return None",
        ).replace("        self.commit()", "        pass")
        self._assert_no_borrow(
            source + "def main():\n    with Transaction() as other:\n        other.commit()\n",
            "commit",
        )

    def test_complete_self_return_and_nonmethod_data_field_keep_original_receiver(self):
        tree = ast.parse(
            _PROOF_BOUNDARY_TRANSACTION
            + "def main():\n"
            "    with Transaction() as transaction:\n"
            "        transaction.ready = True\n"
            "        transaction.commit()\n"
        )
        graph = SUBJECT.local_call_graph(tree)
        self.assertIs(graph.definitions["commit"], self._original_commit(tree))
        self.assertIn("commit", _reachable_from(graph))

    def test_instance_dispatch_replacement_does_not_borrow_the_original_method(self):
        cases = (
            ("direct-slot", _PROOF_BOUNDARY_TRANSACTION, "        transaction.commit = innocent\n        transaction.commit()\n"),
            ("alias-slot", _PROOF_BOUNDARY_TRANSACTION, "        alias = transaction\n        alias.commit = innocent\n        transaction.commit()\n"),
            (
                "constructor-slot",
                _PROOF_BOUNDARY_TRANSACTION.replace(
                    "        self.ready = False",
                    "        self.ready = False\n        self.commit = innocent",
                ),
                "        transaction.commit()\n",
            ),
        )
        for label, declaration, body in cases:
            with self.subTest(case=label):
                self._assert_no_original_commit_borrow(
                    declaration + "\ndef main():\n    with Transaction() as transaction:\n" + body,
                )

    def test_partial_self_returns_do_not_prove_all_normal_enter_results(self):
        for label, enter in (
            ("conditional-fallthrough", "        if self.ready:\n            return self"),
            ("empty-loop-fallthrough", "        for unused in ():\n            return self"),
        ):
            source = _PROOF_BOUNDARY_TRANSACTION.replace("        return self", enter) + (
                "def main():\n"
                "    with Transaction() as transaction:\n"
                "        transaction.commit()\n"
            )
            with self.subTest(case=label):
                self._assert_no_original_commit_borrow(source)

    def test_namespace_escape_cannot_preserve_a_method_dispatch_certificate(self):
        cases = (
            ("setattr", "", "        setattr(transaction, 'commit', innocent)\n        transaction.commit()\n"),
            ("vars-subscript", "", "        namespace = vars(transaction)\n        namespace['commit'] = innocent\n        transaction.commit()\n"),
            (
                "known-helper-escape",
                "def replace_dispatch(receiver):\n    receiver.commit = innocent\n",
                "        replace_dispatch(transaction)\n        transaction.commit()\n",
            ),
        )
        for label, extra, body in cases:
            with self.subTest(case=label):
                self._assert_no_original_commit_borrow(
                    _PROOF_BOUNDARY_TRANSACTION
                    + extra
                    + "\ndef main():\n    with Transaction() as transaction:\n"
                    + body,
                )

    def test_normal_instance_data_field_preserves_original_method(self):
        tree = ast.parse(
            "class Transaction:\n"
            "    def commit(self):\n"
            "        return None\n"
            "def main():\n"
            "    tx = Transaction()\n"
            "    tx.ready = True\n"
            "    tx.commit()\n"
        )
        graph = SUBJECT.local_call_graph(tree)
        self.assertIn("main", graph)
        labels = _labels_for_definitions(self, graph, {"commit": tree.body[0].body[0]})
        self.assertIn(labels["commit"], _reachable_from(graph))

    def test_special_namespace_replacement_cannot_borrow_original_method(self):
        for label, replacement, actual_role in (
            ("instance-class", "tx.__class__ = Other", "other"),
            ("instance-dictionary", "tx.__dict__ = {'commit': innocent}", "innocent"),
        ):
            source = (
                "class Other:\n"
                "    def commit(self):\n"
                "        return None\n"
                "class Transaction:\n"
                "    def commit(self):\n"
                "        return None\n"
                "def innocent():\n"
                "    return None\n"
                "def main():\n"
                "    tx = Transaction()\n"
                f"    {replacement}\n"
                "    tx.commit()\n"
            )
            with self.subTest(case=label):
                tree = ast.parse(source)
                definitions = {
                    "other": tree.body[0].body[0],
                    "original": tree.body[1].body[0],
                    "innocent": tree.body[2],
                }
                try:
                    graph = SUBJECT.local_call_graph(tree)
                except AssertionError as error:
                    self.assertTrue(str(error).startswith("WDISC_UNRESOLVED"), str(error))
                    continue
                self.assertIn("main", graph)
                labels = _labels_for_definitions(self, graph, definitions)
                reached = _reachable_from(graph)
                self.assertNotIn(labels["original"], reached)
                self.assertIn(labels[actual_role], reached)


# ---------------------------------------------------------------------------
# 4. Graph scope memoization, mutable summary epoch, and FFI / pair structural
#    certificates (#06; synthetic whole-AST type_params pins removed)
# ---------------------------------------------------------------------------

_MEMO_LITERAL = (
    "class Transaction:\n"
    "    def commit(self):\n"
    "        return None\n"
    "    def prepare(self):\n"
    "        return None\n"
    "    def close(self):\n"
    "        return None\n"
    "def foreign():\n"
    "    return None\n"
    "def main():\n"
    "    tx = Transaction()\n"
    "    tx.commit()\n"
)

_SUMMARY_PASS = (
    "import os\n"
    "def publish(destination):\n"
    "    pass\n"
    "def main():\n"
    "    publish('01-global.yaml')\n"
)

_SUMMARY_WRITE = (
    "import os\n"
    "def publish(destination):\n"
    "    os.replace('temporary', destination)\n"
    "def main():\n"
    "    publish('01-global.yaml')\n"
)

_SUPPORTED_FFI_LITERAL = (
    "import ctypes\nimport os\nimport sys\nfrom pathlib import Path\n"
    "def _rename_noreplace(source, destination):\n"
    "    destination = Path('/srv/http/01-global.yaml')\n"
    "    if sys.platform.startswith('linux'):\n"
    "        libc = ctypes.CDLL(None, use_errno=True)\n"
    "        renameat2 = getattr(libc, 'renameat2', None)\n"
    "        if renameat2 is not None:\n"
    "            renameat2.argtypes = (ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint)\n"
    "            renameat2.restype = ctypes.c_int\n"
    "            renameat2(-100, os.fsencode(source), -100, os.fsencode(destination), 1)\n"
)

_PAIR_STRUCTURAL_CASES = (
    (
        "load-report",
        ("DAY0-Prepare/11-load.py", "tools/generation_report.py"),
        ("_source_bound_load_report_path", "_reviewed_load_report_structural_path"),
        {
            "native_guard": "local_services_supported and runtime_backend_instance.name == 'systemd' and (not args.dry_run)",
            "quiesce": "stop_native_ztp_monitors(HTTP_ROOT)",
            "handoff": "generation_report.commit_prepared_generation_report(report_candidate)",
            "mutation": "os.replace(candidate.temporary.name, REPORT_NAME, src_dir_fd=descriptor, dst_dir_fd=descriptor)",
        },
        {"native_guard": 0, "quiesce": 0, "handoff": 0, "mutation": 1},
        (
            ("import generation_report\n", "import unrelated_report as generation_report\n"),
            ('REPORT_NAME = "generation-report.json"', 'REPORT_NAME = "unexpected-report.json"'),
        ),
    ),
    (
        "feedback-runtime",
        ("ztp/optimize/feedback.py", "tools/ztp_service_runtime.py"),
        ("_source_bound_feedback_recovery_path", "_feedback_recovery_structural_path"),
        {
            "lock": "deployment_lock(plan.http_base)",
            "stop": "stop_native_ztp_monitors(plan.http_base)",
            "recover": "recover_global_writeback_state(authority, workspace_root=plan.http_base, held_lock_fd=held_lock_fd)",
            "pid_files": "_native_monitor_pid_files(root)",
        },
        {"lock": 0, "stop": 0, "recover": 0, "pid_files": 1},
        (
            ("stop_native_ztp_monitors(plan.http_base)", "unrelated_stop(plan.http_base)"),
            ("pid_files = _native_monitor_pid_files(root)", "pid_files = ()"),
        ),
    ),
)


class GraphScopeMemoAndEpochClassifierTests(unittest.TestCase):
    def _change_original_publish_body(self, tree: ast.Module, replacement_source: str):
        original_module = tree
        original_function = tree.body[1]
        replacement = ast.parse(replacement_source)
        original_function.body[:] = replacement.body[1].body
        self.assertIs(tree, original_module)
        self.assertIs(tree.body[1], original_function)
        return original_function

    def _consume_actual_scanner_and_ordering(self, tree: ast.Module):
        discovered = SUBJECT.literal_governed_mutation_sinks(tree)
        self.assertIs(type(discovered), set)
        if not discovered:
            return discovered, "EMPTY"
        self.assertEqual(discovered, {"publish", "main"})
        ordering = SUBJECT.assert_quiesce_structurally_precedes_reachable_sink
        self.assertIs(ordering.__globals__, SUBJECT.__dict__)
        error = None
        try:
            ordering(self, tree, "main", discovered)
        except AssertionError as caught:
            error = caught
        self.assertIsNotNone(error, "ACTUAL_NO_STOP_WRITER_MUST_BE_REFUSED")
        self.assertEqual(error.args, ("[] is not true : main has no direct quiesce",))
        self.assertTrue(_error_from_original_function(error, ordering))
        return discovered, "HOLD"

    @staticmethod
    def _with_private_type_params(tree: ast.Module, values):
        function = tree.body[4]
        if "type_params" not in function._fields:
            function._fields = (*function._fields, "type_params")
        function.type_params = values
        return tree

    @staticmethod
    def _private_empty_schema(tree: ast.Module) -> ast.Module:
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                if "type_params" not in node._fields:
                    node._fields = (*node._fields, "type_params")
                node.type_params = []
        return tree

    def _inspect_ffi_without_mutating_tree(self, tree: ast.Module, relative: str):
        before_dump = ast.dump(tree, include_attributes=True)
        before_nodes = tuple(ast.walk(tree))
        before_fields = tuple(node._fields for node in before_nodes)
        before_global_fields = ast.FunctionDef._fields
        helper = SUBJECT._source_bound_native_rename_calls
        self.assertIs(helper.__globals__, SUBJECT.__dict__)
        actual = helper(tree, relative)
        self.assertEqual(ast.dump(tree, include_attributes=True), before_dump)
        after_nodes = tuple(ast.walk(tree))
        self.assertEqual(len(after_nodes), len(before_nodes))
        self.assertTrue(all(a is b for a, b in zip(after_nodes, before_nodes)))
        self.assertEqual(tuple(node._fields for node in after_nodes), before_fields)
        self.assertIs(ast.FunctionDef._fields, before_global_fields)
        return actual

    def _resolve_pair_helper(self, candidate_names: tuple[str, ...]):
        for name in candidate_names:
            helper = SUBJECT.__dict__.get(name)
            if callable(helper):
                self.assertIs(helper.__globals__, SUBJECT.__dict__)
                return helper
        self.fail(f"missing pair structural helper among {candidate_names}")

    def _inspect_pair_without_original_changes(self, candidate_names: tuple[str, ...], trees):
        helper = self._resolve_pair_helper(candidate_names)
        before_dumps = tuple(ast.dump(tree, include_attributes=True) for tree in trees)
        before_nodes = tuple(tuple(ast.walk(tree)) for tree in trees)
        before_fields = tuple(tuple(node._fields for node in nodes) for nodes in before_nodes)
        classes = (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)
        before_global_fields = tuple(cls._fields for cls in classes)
        proof = helper(*trees)
        self.assertEqual(
            tuple(ast.dump(tree, include_attributes=True) for tree in trees), before_dumps,
        )
        after_nodes = tuple(tuple(ast.walk(tree)) for tree in trees)
        self.assertEqual(tuple(map(len, after_nodes)), tuple(map(len, before_nodes)))
        for original, after in zip(before_nodes, after_nodes):
            self.assertTrue(all(a is b for a, b in zip(original, after)))
        self.assertEqual(
            tuple(tuple(node._fields for node in nodes) for nodes in after_nodes), before_fields,
        )
        self.assertTrue(
            all(cls._fields is previous for cls, previous in zip(classes, before_global_fields)),
        )
        return proof, before_nodes

    def test_each_original_scope_is_derived_once_per_graph_and_again_next_graph(self):
        tree = ast.parse(_MEMO_LITERAL)
        transaction, foreign, main = tree.body
        expected_scopes = {tree, transaction, foreign, main, *transaction.body}
        real_bindings = SUBJECT._source_scope_bindings
        snapshots = []
        for invocation in (1, 2):
            with self.subTest(invocation=invocation):
                counts = {}

                def counted(scope):
                    counts[scope] = counts.get(scope, 0) + 1
                    return real_bindings(scope)

                with mock.patch.object(SUBJECT, "_source_scope_bindings", new=counted):
                    graph = SUBJECT.local_call_graph(tree)
                snapshots.append(counts)
                self.assertEqual(
                    {
                        "commit": set(),
                        "prepare": set(),
                        "close": set(),
                        "foreign": set(),
                        "main": {"commit"},
                    },
                    dict(graph),
                )
                self.assertIs(transaction.body[0], graph.definitions["commit"])
                self.assertIs(transaction.body[1], graph.definitions["prepare"])
                self.assertIs(transaction.body[2], graph.definitions["close"])
                self.assertIs(foreign, graph.definitions["foreign"])
                self.assertIs(main, graph.definitions["main"])
                self.assertEqual(expected_scopes, set(counts))
                self.assertEqual({scope: 1 for scope in expected_scopes}, counts)
        self.assertIsNot(snapshots[0], snapshots[1])
        self.assertEqual(snapshots[0], snapshots[1])

    def test_same_ast_new_graph_rejects_a_new_literal_receiver_mutation(self):
        tree = ast.parse(_MEMO_LITERAL)
        first = SUBJECT.local_call_graph(tree)
        self.assertEqual({"commit"}, first["main"])
        self.assertIs(tree.body[0].body[0], first.definitions["commit"])
        mutation = ast.parse("setattr(tx, 'commit', foreign)").body[0]
        tree.body[2].body.insert(1, mutation)
        with self.assertRaisesRegex(AssertionError, "^WDISC_UNRESOLVED:"):
            SUBJECT.local_call_graph(tree)

    def test_colliding_owner_labels_and_actual_callsite_edges_remain_original(self):
        tree = ast.parse(
            "class Transaction:\n"
            "    def commit(self):\n"
            "        return None\n"
            "class Display:\n"
            "    def commit(self):\n"
            "        return None\n"
            "def main():\n"
            "    tx = Transaction()\n"
            "    tx.commit()\n"
        )
        graph = SUBJECT.local_call_graph(tree)
        self.assertEqual(
            {
                "<module>.Transaction.commit@2": set(),
                "<module>.Display.commit@5": set(),
                "main": {"<module>.Transaction.commit@2"},
            },
            dict(graph),
        )
        self.assertIs(tree.body[0].body[0], graph.definitions["<module>.Transaction.commit@2"])
        self.assertIs(tree.body[1].body[0], graph.definitions["<module>.Display.commit@5"])
        original_call = tree.body[2].body[1].value
        self.assertEqual({"<module>.Transaction.commit@2"}, graph.call_targets[original_call])

    def test_same_module_and_function_pass_to_write_recomputes_parameter_summary(self):
        tree = ast.parse(_SUMMARY_PASS)
        function = tree.body[1]
        self.assertEqual(SUBJECT.generic_mutation_parameter_summaries(tree)["publish"], set())
        self.assertEqual(
            SUBJECT.generic_mutation_parameter_summaries(ast.parse(_SUMMARY_WRITE))["publish"],
            {0},
        )
        self.assertIs(self._change_original_publish_body(tree, _SUMMARY_WRITE), function)
        self.assertEqual(SUBJECT.generic_mutation_parameter_summaries(tree)["publish"], {0})

    def test_same_module_and_function_write_to_pass_drops_parameter_taint(self):
        tree = ast.parse(_SUMMARY_WRITE)
        function = tree.body[1]
        self.assertEqual(SUBJECT.generic_mutation_parameter_summaries(tree)["publish"], {0})
        self.assertEqual(
            SUBJECT.generic_mutation_parameter_summaries(ast.parse(_SUMMARY_PASS))["publish"],
            set(),
        )
        self.assertIs(self._change_original_publish_body(tree, _SUMMARY_PASS), function)
        self.assertEqual(SUBJECT.generic_mutation_parameter_summaries(tree)["publish"], set())

    def test_scanner_then_original_ordering_sees_new_write_in_same_ast(self):
        tree = ast.parse(_SUMMARY_PASS)
        self.assertEqual(self._consume_actual_scanner_and_ordering(tree), (set(), "EMPTY"))
        self.assertEqual(
            self._consume_actual_scanner_and_ordering(ast.parse(_SUMMARY_WRITE)),
            ({"publish", "main"}, "HOLD"),
        )
        self._change_original_publish_body(tree, _SUMMARY_WRITE)
        self.assertEqual(
            self._consume_actual_scanner_and_ordering(tree), ({"publish", "main"}, "HOLD"),
        )

    def test_scanner_then_original_ordering_drops_removed_write_in_same_ast(self):
        tree = ast.parse(_SUMMARY_WRITE)
        self.assertEqual(
            self._consume_actual_scanner_and_ordering(tree), ({"publish", "main"}, "HOLD"),
        )
        self.assertEqual(
            self._consume_actual_scanner_and_ordering(ast.parse(_SUMMARY_PASS)),
            (set(), "EMPTY"),
        )
        self._change_original_publish_body(tree, _SUMMARY_PASS)
        self.assertEqual(self._consume_actual_scanner_and_ordering(tree), (set(), "EMPTY"))

    def test_editing_first_returned_set_cannot_change_later_summary(self):
        tree = ast.parse(_SUMMARY_WRITE)
        returned = SUBJECT.generic_mutation_parameter_summaries(tree)
        self.assertEqual(returned["publish"], {0})
        returned["publish"].clear()
        self.assertEqual(returned["publish"], set())
        after = SUBJECT.generic_mutation_parameter_summaries(tree)
        self.assertEqual(after["publish"], {0})

    def test_deleting_key_from_cache_hit_return_cannot_change_later_summary(self):
        tree = ast.parse(_SUMMARY_WRITE)
        first = SUBJECT.generic_mutation_parameter_summaries(tree)
        self.assertEqual(first["publish"], {0})
        cache_hit_return = SUBJECT.generic_mutation_parameter_summaries(tree)
        self.assertEqual(cache_hit_return["publish"], {0})
        del cache_hit_return["publish"]
        self.assertNotIn("publish", cache_hit_return)
        after = SUBJECT.generic_mutation_parameter_summaries(tree)
        self.assertIn("publish", after)
        self.assertEqual(after["publish"], {0})

    def test_edited_returned_data_cannot_hide_writer_from_original_ordering(self):
        self.assertEqual(
            self._consume_actual_scanner_and_ordering(ast.parse(_SUMMARY_WRITE)),
            ({"publish", "main"}, "HOLD"),
        )
        tree = ast.parse(_SUMMARY_WRITE)
        returned = SUBJECT.generic_mutation_parameter_summaries(tree)
        self.assertEqual(returned["publish"], {0})
        returned["publish"].clear()
        self.assertEqual(
            self._consume_actual_scanner_and_ordering(tree), ({"publish", "main"}, "HOLD"),
        )

    def test_supported_ffi_retains_original_call_across_empty_schema_metadata(self):
        cases = (
            ("ordinary-parsed", ast.parse(_SUPPORTED_FFI_LITERAL)),
            (
                "modeled-empty-type-params",
                self._with_private_type_params(ast.parse(_SUPPORTED_FFI_LITERAL), []),
            ),
        )
        for label, tree in cases:
            with self.subTest(schema=label):
                original_call = tree.body[4].body[1].body[2].body[2].value
                self.assertIs(type(original_call), ast.Call)
                actual = self._inspect_ffi_without_mutating_tree(
                    tree, "tools/deploy-shared-artifacts.py",
                )
                self.assertEqual(len(actual), 1)
                self.assertIs(next(iter(actual)), original_call)
                self.assertEqual(actual[original_call], "libc.renameat2")

    def test_ffi_source_or_path_drift_withdraws_certificate(self):
        changed_flag = _SUPPORTED_FFI_LITERAL.replace(
            "os.fsencode(destination), 1)", "os.fsencode(destination), 2)",
        )
        changed_restype = _SUPPORTED_FFI_LITERAL.replace(
            "renameat2.restype = ctypes.c_int", "renameat2.restype = ctypes.c_long",
        )
        reflective_mutation = _SUPPORTED_FFI_LITERAL + "ctypes.CDLL = None\n"
        cases = (
            ("changed-no-replace-flag", ast.parse(changed_flag), "tools/deploy-shared-artifacts.py"),
            ("changed-restype", ast.parse(changed_restype), "tools/deploy-shared-artifacts.py"),
            ("reflective-module-write", ast.parse(reflective_mutation), "tools/deploy-shared-artifacts.py"),
            ("foreign-source-path", ast.parse(_SUPPORTED_FFI_LITERAL), "tools/not-the-reviewed-ffi.py"),
        )
        for label, tree, relative in cases:
            with self.subTest(refusal=label):
                self.assertEqual(self._inspect_ffi_without_mutating_tree(tree, relative), {})

    def test_original_source_pair_roles_survive_empty_schema_metadata(self):
        for label, paths, helper_names, expected, role_owners, _mutants in _PAIR_STRUCTURAL_CASES:
            sources = tuple(
                (SUBJECT.ROOT / path).read_text(encoding="utf-8") for path in paths
            )
            for modeled in (False, True):
                with self.subTest(pair=label, modeled_empty=modeled):
                    trees = tuple(ast.parse(source) for source in sources)
                    if modeled:
                        for tree in trees:
                            self._private_empty_schema(tree)
                    proof, original_nodes = self._inspect_pair_without_original_changes(
                        helper_names, trees,
                    )
                    self.assertEqual(set(proof), set(expected))
                    self.assertEqual(
                        {role: ast.unparse(node) for role, node in proof.items()}, expected,
                    )
                    for role, node in proof.items():
                        self.assertTrue(
                            any(node is original for original in original_nodes[role_owners[role]]),
                        )

    def test_each_source_endpoint_content_drift_is_refused(self):
        for label, paths, helper_names, _expected, _role_owners, mutants in _PAIR_STRUCTURAL_CASES:
            sources = tuple(
                (SUBJECT.ROOT / path).read_text(encoding="utf-8") for path in paths
            )
            for endpoint in (0, 1):
                with self.subTest(pair=label, endpoint=endpoint):
                    current_sources = list(sources)
                    needle, replacement = mutants[endpoint]
                    self.assertEqual(current_sources[endpoint].count(needle), 1)
                    current_sources[endpoint] = current_sources[endpoint].replace(
                        needle, replacement, 1,
                    )
                    trees = tuple(
                        self._private_empty_schema(ast.parse(source))
                        for source in current_sources
                    )
                    proof, _nodes = self._inspect_pair_without_original_changes(
                        helper_names, trees,
                    )
                    self.assertEqual(proof, {})


# ---------------------------------------------------------------------------
# 5. Owned attribute destination, call graph, collision consumers, entry
#    projection, and definition index (#09, #10, #11, #13, #14)
# ---------------------------------------------------------------------------

_COLLISION_CONSUMER_SOURCE = (
    "import os\n"
    "def stop_native_ztp_monitors(root):\n"
    "    pass\n"
    "class Writer:\n"
    "    def commit(self):\n"
    "        os.unlink('01-global.yaml')\n"
    "class Display:\n"
    "    def commit(self):\n"
    "        pass\n"
    "def main():\n"
    "    writer = Writer()\n"
    "    writer.commit()\n"
    "    stop_native_ztp_monitors('.')\n"
)


class OwnedGraphAndSinkClassifierTests(unittest.TestCase):
    @staticmethod
    def _scan(source: str) -> set[str]:
        return SUBJECT.literal_governed_mutation_sinks(ast.parse(source))

    def test_same_owner_attribute_reaches_real_replace(self):
        self.assertEqual(
            {"commit"},
            self._scan(
                "import os\n"
                "class Transaction:\n"
                "    def bind(self):\n"
                "        target = '01-global.yaml'\n"
                "        self.target = target\n"
                "    def commit(self):\n"
                "        os.replace('candidate', self.target)\n"
            ),
        )

    def test_same_basename_other_owner_and_other_field_do_not_inherit(self):
        self.assertEqual(
            set(),
            self._scan(
                "import os\n"
                "class Transaction:\n"
                "    def bind(self):\n"
                "        self.target = '01-global.yaml'\n"
                "    def commit(self):\n"
                "        self.output = 'scratch.txt'\n"
                "        os.replace('candidate', self.output)\n"
                "class Display:\n"
                "    def commit(self):\n"
                "        self.target = 'scratch.txt'\n"
                "        os.replace('candidate', self.target)\n"
            ),
        )

    def test_transitive_same_owner_fields_are_order_independent(self):
        self.assertEqual(
            {"commit"},
            self._scan(
                "import os\n"
                "class Transaction:\n"
                "    def commit(self):\n"
                "        target = self.final.name\n"
                "        os.replace('candidate', target)\n"
                "    def derive(self):\n"
                "        self.final = self.original\n"
                "    def bind(self):\n"
                "        self.original = '01-global.yaml'\n"
            ),
        )

    def test_actual_feedback_commit_destination_not_only_old_open_summary(self):
        source = (Path(SUBJECT.ROOT) / "ztp/optimize/feedback.py").read_text(encoding="utf-8")
        self.assertIn("commit", self._scan(source))
        spelling = "temporary_name, self.target_path.name,"
        self.assertEqual(1, source.count(spelling))
        changed = source.replace(spelling, "temporary_name, 'scratch.txt',")
        self.assertNotIn("commit", self._scan(changed))

    def test_context_manager_entry_and_exit_reach_original_methods(self):
        tree = ast.parse(
            "class Transaction:\n"
            "    def __enter__(self):\n"
            "        self.snapshot()\n"
            "        return self\n"
            "    def snapshot(self):\n"
            "        return None\n"
            "    def __exit__(self, kind, error, traceback):\n"
            "        self.commit()\n"
            "    def commit(self):\n"
            "        return None\n"
            "def main():\n"
            "    with Transaction() as transaction:\n"
            "        pass\n"
        )
        reached = _reachable_from(SUBJECT.local_call_graph(tree), "main")
        self.assertIn("snapshot", reached)
        self.assertIn("commit", reached)

    def test_unrelated_bound_method_cannot_borrow_module_function(self):
        tree = ast.parse(
            "def commit():\n"
            "    return None\n"
            "class Display:\n"
            "    def commit(self):\n"
            "        return None\n"
            "def main():\n"
            "    display = Display()\n"
            "    display.commit()\n"
        )
        try:
            graph = SUBJECT.local_call_graph(tree)
        except AssertionError as error:
            self.assertTrue(str(error).startswith("WDISC_UNRESOLVED"), str(error))
        else:
            self.assertNotIn("commit", graph["main"])

    def test_actual_feedback_entry_reaches_real_snapshot_and_commit(self):
        tree = ast.parse(
            (Path(SUBJECT.ROOT) / "ztp/optimize/feedback.py").read_text(encoding="utf-8")
        )
        reached = _reachable_from(SUBJECT.local_call_graph(tree), "main")
        self.assertIn("_snapshot_authority", reached)
        self.assertIn("commit", reached)

    def test_correct_writer_collision_preserves_qualified_original_sink(self):
        tree = ast.parse(_COLLISION_CONSUMER_SOURCE)
        self.assertEqual(
            {"<module>.Writer.commit@5", "main"},
            SUBJECT.literal_governed_mutation_sinks(tree),
        )

    def test_discovered_collision_sink_before_stop_is_rejected(self):
        tree = ast.parse(_COLLISION_CONSUMER_SOURCE)
        sinks = SUBJECT.literal_governed_mutation_sinks(tree)
        with self.assertRaises(AssertionError):
            SUBJECT.assert_quiesce_structurally_precedes_reachable_sink(
                self, tree, "main", sinks,
            )

    def test_discovered_collision_sink_after_stop_remains_supported(self):
        tree = ast.parse(
            _COLLISION_CONSUMER_SOURCE.replace(
                "    writer.commit()\n    stop_native_ztp_monitors('.')",
                "    stop_native_ztp_monitors('.')\n    writer.commit()",
            )
        )
        SUBJECT.assert_quiesce_structurally_precedes_reachable_sink(
            self, tree, "main", SUBJECT.literal_governed_mutation_sinks(tree),
        )

    def test_original_bound_writer_adds_its_actual_module_entry(self):
        tree = ast.parse(
            "import os\n"
            "class Writer:\n"
            "    def commit(self):\n"
            "        os.unlink('01-global.yaml')\n"
            "def main():\n"
            "    tx = Writer()\n"
            "    tx.commit()\n"
        )
        self.assertEqual({"commit", "main"}, SUBJECT.literal_governed_mutation_sinks(tree))

    def test_unrelated_same_named_method_cannot_supply_entry_coverage(self):
        tree = ast.parse(
            "import os\n"
            "class Writer:\n"
            "    def commit(self):\n"
            "        os.unlink('01-global.yaml')\n"
            "class Display:\n"
            "    def commit(self):\n"
            "        return None\n"
            "def main():\n"
            "    display = Display()\n"
            "    display.commit()\n"
        )
        self.assertEqual(
            {"<module>.Writer.commit@3"}, SUBJECT.literal_governed_mutation_sinks(tree),
        )

    def test_invoked_nested_definition_is_original_not_module_function(self):
        tree = ast.parse(
            "def main():\n"
            "    def extract():\n"
            "        return None\n"
            "    extract()\n"
        )
        nested = tree.body[0].body[0]
        graph = SUBJECT.local_call_graph(tree)
        self.assertNotIn("extract", SUBJECT.production_functions(tree))
        self.assertIn("extract", graph["main"])
        self.assertIs(nested, graph.definitions["extract"])


# ---------------------------------------------------------------------------
# 6. Quiesce ordering phases, scope phase boundaries, stop provenance, and
#    indexed git source census (#15, #17, #18, #19)
# ---------------------------------------------------------------------------

_ORDER_PHASE_PRELUDE = (
    "import os\n"
    "def stop_native_ztp_monitors(root):\n"
    "    return None\n"
    "class Transaction:\n"
    "    def __enter__(self):\n"
    "        return self\n"
    "    def __exit__(self, kind, error, traceback):\n"
    "        self.commit()\n"
    "    def commit(self):\n"
    "        os.unlink('01-global.yaml')\n"
)

_STOP_PROVENANCE_BODY = (
    "def write_authority():\n"
    "    pass\n"
    "def main(parser):\n"
    "    try:\n"
    "        stop_native_ztp_monitors('.')\n"
    "    except Exception:\n"
    "        parser.error('fatal')\n"
    "    write_authority()\n"
)

_EXPECTED_QUIESCE_CALLERS = {
    "DAY0-Prepare/01-a-setup.py": {"_main_locked"},
    "DAY0-Prepare/02-unsetup.py": {"main"},
    "DAY0-Prepare/11-load.py": {"main", "quiesce_services", "stop_other_ztp_monitors"},
    "DAY0-Prepare/13-unload.py": {"stop_monitor"},
    "tools/deployment_prewrite_guard.py": {"quiesce_for_source_update"},
    "tools/password-update.py": {"rotate_project_passwords"},
    "ztp/config/cumulus/template/P2P/b-xlsx_to_dot.py": {"main"},
    "ztp/config/isc-dhcp-server/c1-generate_dhcp.py": {"main"},
    "ztp/optimize/feedback.py": {"main"},
}


class QuiesceOrderingAndProvenanceClassifierTests(unittest.TestCase):
    def _check_order(self, source: str) -> None:
        SUBJECT.assert_quiesce_structurally_precedes_reachable_sink(
            self, ast.parse(source), "main", {"commit"},
        )

    def test_exit_write_before_later_stop_is_rejected(self):
        with self.assertRaises(AssertionError):
            self._check_order(
                _ORDER_PHASE_PRELUDE
                + "def main():\n    with Transaction() as transaction:\n        pass\n    stop_native_ztp_monitors('.')\n"
            )

    def test_exit_write_after_stop_in_body_is_allowed(self):
        self._check_order(
            _ORDER_PHASE_PRELUDE
            + "def main():\n    with Transaction() as transaction:\n        stop_native_ztp_monitors('.')\n"
        )

    def test_unused_nested_stop_cannot_authorize_later_write(self):
        with self.assertRaises(AssertionError):
            self._check_order(
                _ORDER_PHASE_PRELUDE
                + "def main():\n"
                "    def never_called():\n"
                "        stop_native_ztp_monitors('.')\n"
                "    with Transaction() as transaction:\n"
                "        pass\n"
            )

    def test_foreign_stop_cannot_borrow_module_stop_identity(self):
        with self.assertRaises(AssertionError):
            self._check_order(
                _ORDER_PHASE_PRELUDE
                + "class Display:\n"
                "    def stop_native_ztp_monitors(self, root):\n"
                "        return None\n"
                "def main():\n"
                "    display = Display()\n"
                "    display.stop_native_ztp_monitors('.')\n"
                "    with Transaction() as transaction:\n"
                "        pass\n"
            )

    def test_return_exit_cannot_borrow_unreachable_later_stop(self):
        with self.assertRaises(AssertionError):
            self._check_order(
                _ORDER_PHASE_PRELUDE
                + "def main():\n"
                "    with Transaction() as transaction:\n"
                "        return\n"
                "        stop_native_ztp_monitors('.')\n"
            )

    def test_enter_write_cannot_borrow_stop_in_body(self):
        entering = _ORDER_PHASE_PRELUDE.replace(
            "        return self", "        self.commit()\n        return self",
        )
        with self.assertRaises(AssertionError):
            self._check_order(
                entering
                + "def main():\n    with Transaction() as transaction:\n        stop_native_ztp_monitors('.')\n"
            )

    def test_unused_lambda_stop_does_not_authorize_context_exit_write(self):
        with self.assertRaises(AssertionError):
            self._check_order(
                _ORDER_PHASE_PRELUDE
                + "def main():\n"
                "    unused = lambda: stop_native_ztp_monitors('.')\n"
                "    with Transaction():\n"
                "        pass\n"
            )

    def test_exception_exit_cannot_borrow_unreachable_later_stop(self):
        with self.assertRaises(AssertionError):
            self._check_order(
                _ORDER_PHASE_PRELUDE
                + "def main():\n"
                "    with Transaction():\n"
                "        raise RuntimeError('injected')\n"
                "        stop_native_ztp_monitors('.')\n"
            )

    def test_bound_stop_keeps_original_argparse_terminal_guard(self):
        source = "from tools.ztp_service_runtime import stop_native_ztp_monitors\n" + _STOP_PROVENANCE_BODY
        SUBJECT.assert_quiesce_structurally_precedes_reachable_sink(
            self, ast.parse(source), "main", {"write_authority"},
        )

    def test_unbound_stop_name_is_not_a_trusted_quiesce(self):
        with self.assertRaises(AssertionError):
            SUBJECT.assert_quiesce_structurally_precedes_reachable_sink(
                self, ast.parse(_STOP_PROVENANCE_BODY), "main", {"write_authority"},
            )

    def test_evidence_copy_is_not_source_but_tracked_extra_caller_still_fails(self):
        def discover_indexed_callers(repo_root: Path) -> dict[str, set[str]]:
            discovered: dict[str, set[str]] = {}
            for source in SUBJECT._tracked_production_python_paths(repo_root):
                relative = source.relative_to(repo_root)
                tree = ast.parse(source.read_text(encoding="utf-8"), filename=str(relative))
                callers = {
                    node.name
                    for node in ast.walk(tree)
                    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
                    and "stop_native_ztp_monitors" in SUBJECT.call_names(node)
                }
                if callers:
                    discovered[relative.as_posix()] = callers
            return discovered

        with tempfile.TemporaryDirectory(prefix="h-census-source-") as directory:
            root = Path(directory)
            init = subprocess.run(
                ["git", "init", "-q", str(root)],
                check=False,
                capture_output=True,
                text=True,
            )
            if init.returncode != 0:
                if "Operation not permitted" not in init.stderr:
                    init.check_returncode()
                git_dir = root / ".git"
                (git_dir / "objects").mkdir(parents=True, exist_ok=True)
                (git_dir / "refs" / "heads").mkdir(parents=True, exist_ok=True)
                (git_dir / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
            (root / ".gitignore").write_text("outputs/\n", encoding="utf-8")
            for relative, names in _EXPECTED_QUIESCE_CALLERS.items():
                path = root / relative
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(
                    "".join(
                        f"def {name}():\n    stop_native_ztp_monitors()\n"
                        for name in sorted(names)
                    ),
                    encoding="utf-8",
                )
            artifact = root / "outputs/received.py"
            artifact.parent.mkdir()
            artifact.write_text(
                "def unrelated_evidence_copy():\n    stop_native_ztp_monitors()\n",
                encoding="utf-8",
            )
            subprocess.run(
                ["git", "-C", str(root), "add", "--", ".gitignore", *_EXPECTED_QUIESCE_CALLERS],
                check=True,
                capture_output=True,
            )
            self.assertEqual(_EXPECTED_QUIESCE_CALLERS, discover_indexed_callers(root))
            hostile = root / "tools/new_quiesce.py"
            hostile.write_text("def covert():\n    stop_native_ztp_monitors()\n", encoding="utf-8")
            subprocess.run(
                ["git", "-C", str(root), "add", "--", "tools/new_quiesce.py"],
                check=True,
                capture_output=True,
            )
            after = discover_indexed_callers(root)
            self.assertIn("tools/new_quiesce.py", after)
            self.assertEqual({"covert"}, after["tools/new_quiesce.py"])


# ---------------------------------------------------------------------------
# 7. Alias closure, conflict handling, and same-interpreter cache contracts
#    (#20, #24, #34, #35)
# ---------------------------------------------------------------------------

_ALIAS_SINGLE = (
    "import os\n"
    "def mutate():\n"
    "    destination = '01-global.yaml'\n"
    "    alias = os.unlink\n"
    "    alias(destination)\n"
)

_ALIAS_CONFLICT = (
    "import os\n"
    "def mutate():\n"
    "    destination = '01-global.yaml'\n"
    "    alias = os.unlink\n"
    "    alias = os.remove\n"
    "    alias(destination)\n"
)

_ALIAS_CONSUMER_RELATIVE = "tools/new_alias_consumer_literal.py"
_ALIAS_CLASSIFIER_MESSAGE = (
    "unclassified governed mutation sink in tools/new_alias_consumer_literal.py: "
    "local={'mutate'}, imported=set()"
)


def _alias_fixedpoint_probe(source: str, label: str):
    subject = _require_subject_functions(
        "_mutation_aliases",
        "_extend_mutation_aliases",
        "_literal_reflected_mutation",
        "_walk_local_scope",
        "_assigned_names",
    )
    tree = ast.parse(source, filename=f"<new-current679d-alias-{label}>")
    sentinel = _BoundedIterationStop("one held bounded-iteration sentinel")
    counter = {"writes": 0}

    class BoundedAliases(_REAL_DICT):
        def __setitem__(self, key, value):
            counter["writes"] += 1
            if counter["writes"] > 32:
                raise sentinel
            return _REAL_DICT.__setitem__(self, key, value)

    original = subject.__dict__.get("dict", _MISSING)
    result = None
    completed = False
    sentinel_seen = False
    try:
        subject.__dict__["dict"] = BoundedAliases
        try:
            result = subject._mutation_aliases(tree)
            completed = True
        except _BoundedIterationStop as error:
            if error is not sentinel:
                raise SourceAdmissionHold("foreign iteration sentinel") from error
            sentinel_seen = True
    finally:
        if subject.__dict__.get("dict", _MISSING) is not BoundedAliases:
            raise SourceAdmissionHold("received dict slot changed unexpectedly")
        if original is _MISSING:
            del subject.__dict__["dict"]
        else:
            subject.__dict__["dict"] = original
        if subject.__dict__.get("dict", _MISSING) is not original:
            raise SourceAdmissionHold("received dict slot restoration uncertain")
    if completed and not isinstance(result, _REAL_DICT):
        raise SourceAdmissionHold("alias projection is not the existing dict API")
    return result, {
        "label": label,
        "completed": completed,
        "sentinel_seen": sentinel_seen,
        "writes": counter["writes"],
        "dict_binding_restored": True,
    }


def _alias_conflict_workflow(source: str, label: str) -> dict[str, object]:
    subject = _require_subject_functions(
        "literal_governed_mutation_sinks",
        "generic_mutation_parameter_summaries",
        "_assert_governed_writer_is_classified",
        "_mutation_aliases",
        "_extend_mutation_aliases",
        "_delegated_governed_script_constants",
    )
    tree = ast.parse(source, filename=f"<new-scanner-consumer-{label}>")
    if any(
        type(node.value) is str and node.value.endswith(".py")
        for node in ast.walk(tree)
        if isinstance(node, ast.Constant)
    ):
        raise SourceAdmissionHold("literal may depend on delegated script discovery")
    old_cache = subject._GOVERNED_SCRIPT_BASENAMES
    if old_cache is not None and type(old_cache) is not set:
        raise SourceAdmissionHold("unknown original delegated cache")
    old_members = frozenset(old_cache) if old_cache is not None else None
    literal_empty_cache: set[str] = set()
    old_dict = subject.__dict__.get("dict", _MISSING)
    weakcache = subject._GENERIC_MUTATION_SUMMARY_CACHE
    old_items = list(weakcache.items())
    sentinel = _BoundedIterationStop("single held iteration bound")
    counter = {"attempts": 0}

    class BoundedAliases(_REAL_DICT):
        def __setitem__(self, key, value):
            counter["attempts"] += 1
            if counter["attempts"] > 32:
                raise sentinel
            return _REAL_DICT.__setitem__(self, key, value)

    fact: dict[str, object] = {
        "label": label,
        "outcome": "NOT_COMPLETED",
        "scanner_completed": False,
        "discovered": None,
        "classifier_called": False,
        "original_classifier_error": False,
        "scanner_unresolved": False,
        "sentinel_seen": False,
        "write_attempts": 0,
        "restored": False,
    }
    try:
        subject.__dict__["dict"] = BoundedAliases
        subject._GOVERNED_SCRIPT_BASENAMES = literal_empty_cache
        try:
            discovered = subject.literal_governed_mutation_sinks(tree, _ALIAS_CONSUMER_RELATIVE)
        except _BoundedIterationStop as error:
            if error is not sentinel:
                raise SourceAdmissionHold("foreign sentinel") from error
            fact["sentinel_seen"] = True
            fact["outcome"] = "ITERATION_NOT_FINISHED"
        except AssertionError as error:
            if not (
                _error_from_original_function(error, subject.literal_governed_mutation_sinks)
                and error.args
                and type(error.args[0]) is str
                and error.args[0].startswith("WDISC_UNRESOLVED:")
            ):
                raise
            fact["scanner_unresolved"] = True
            fact["outcome"] = "HOLD"
        else:
            if type(discovered) is not set:
                raise SourceAdmissionHold("existing scanner set API missing")
            fact["scanner_completed"] = True
            fact["discovered"] = sorted(discovered)
            if discovered != {"mutate"}:
                fact["outcome"] = "POTENTIAL_WRITER_NOT_RETAINED"
            else:
                fact["classifier_called"] = True
                try:
                    subject._assert_governed_writer_is_classified(
                        _ALIAS_CONSUMER_RELATIVE, discovered, set(), {},
                    )
                except AssertionError as error:
                    if error.args != (_ALIAS_CLASSIFIER_MESSAGE,):
                        raise
                    if not _error_from_original_function(
                        error, subject._assert_governed_writer_is_classified,
                    ):
                        raise SourceAdmissionHold("classifier error not from original function")
                    fact["original_classifier_error"] = True
                    fact["outcome"] = "HOLD"
                else:
                    fact["outcome"] = "UNCLASSIFIED_WRITER_WAS_ACCEPTED"
    finally:
        known = True
        if subject.__dict__.get("dict", _MISSING) is BoundedAliases:
            if old_dict is _MISSING:
                del subject.__dict__["dict"]
            else:
                subject.__dict__["dict"] = old_dict
        else:
            known = False
        if subject._GOVERNED_SCRIPT_BASENAMES is literal_empty_cache and not literal_empty_cache:
            subject._GOVERNED_SCRIPT_BASENAMES = old_cache
        else:
            known = False
        known &= subject.__dict__.get("dict", _MISSING) is old_dict
        known &= subject._GOVERNED_SCRIPT_BASENAMES is old_cache
        known &= old_cache is None or frozenset(old_cache) == old_members
        known &= subject._GENERIC_MUTATION_SUMMARY_CACHE is weakcache
        known &= list(weakcache.items()) == old_items
        if not known:
            raise SourceAdmissionHold("literal fixture slot/cache restoration UNKNOWN")
        fact["restored"] = True
        fact["write_attempts"] = counter["attempts"]
    return fact


class AliasClosureAndCacheClassifierTests(unittest.TestCase):
    def test_identical_canonical_assignments_reach_literal_fixed_point(self):
        result, fact = _alias_fixedpoint_probe(
            "import os\nalias = os.unlink\nalias = os.unlink\n", "identical",
        )
        self.assertTrue(fact["dict_binding_restored"])
        self.assertFalse(fact["sentinel_seen"])
        self.assertTrue(fact["completed"])
        self.assertLessEqual(fact["writes"], 32)
        self.assertEqual(result, {"os": "os", "alias": "os.unlink"})

    def test_conflicting_canonicals_finish_without_unique_exact_alias(self):
        result, fact = _alias_fixedpoint_probe(
            "import os\nalias = os.unlink\nalias = os.remove\n", "conflicting",
        )
        self.assertTrue(fact["dict_binding_restored"])
        self.assertLessEqual(fact["writes"], 33)
        exact_alias = result.get("alias") if fact["completed"] else None
        self.assertEqual((fact["completed"], exact_alias), (True, None))

    def test_governed_conflicting_alias_cannot_disappear_before_real_classifier(self):
        control = _alias_conflict_workflow(_ALIAS_SINGLE, "single")
        self.assertTrue(control["restored"])
        self.assertTrue(control["scanner_completed"])
        self.assertEqual(control["discovered"], ["mutate"])
        self.assertTrue(control["classifier_called"])
        self.assertTrue(control["original_classifier_error"])
        self.assertFalse(control["sentinel_seen"])
        self.assertEqual(control["outcome"], "HOLD")
        conflict = _alias_conflict_workflow(_ALIAS_CONFLICT, "conflicting")
        self.assertTrue(conflict["restored"])
        self.assertLessEqual(conflict["write_attempts"], 33)
        self.assertEqual(conflict["outcome"], "HOLD")

    def test_finite_alias_closure_and_inherited_conflict_without_dict_double(self):
        subject = _require_subject_functions(
            "_mutation_aliases",
            "_extend_mutation_aliases",
            "generic_mutation_parameter_summaries",
        )
        if "dict" in subject.__dict__:
            raise SourceAdmissionHold("no-instrumentation dict-binding premise absent")
        cache = subject._GENERIC_MUTATION_SUMMARY_CACHE
        before_cache = tuple(cache.items())
        before_delegated = subject._GOVERNED_SCRIPT_BASENAMES
        before_root = subject.ROOT
        cases = (
            (
                "repeat",
                "import os\nalias = os.unlink\nalias = os.unlink\n",
                {"os": "os", "alias": "os.unlink"},
            ),
            (
                "forward",
                "import os\na = b\nb = c\nc = d\nd = e\ne = f\nf = g\ng = h\nh = os.unlink\n",
                {
                    "os": "os",
                    "a": "os.unlink",
                    "b": "os.unlink",
                    "c": "os.unlink",
                    "d": "os.unlink",
                    "e": "os.unlink",
                    "f": "os.unlink",
                    "g": "os.unlink",
                    "h": "os.unlink",
                },
            ),
            (
                "reverse",
                "import os\nh = os.unlink\ng = h\nf = g\ne = f\nd = e\nc = d\nb = c\na = b\n",
                {
                    "os": "os",
                    "a": "os.unlink",
                    "b": "os.unlink",
                    "c": "os.unlink",
                    "d": "os.unlink",
                    "e": "os.unlink",
                    "f": "os.unlink",
                    "g": "os.unlink",
                    "h": "os.unlink",
                },
            ),
            (
                "unused-conflict",
                "import os\nalias = os.unlink\nalias = os.remove\n",
                {"os": "os"},
            ),
        )
        for label, source, expected in cases:
            with self.subTest(case=label):
                tree = ast.parse(source, filename=f"<new-uninstrumented-{label}>")
                actual = subject._mutation_aliases(tree)
                self.assertEqual(actual, expected)
                self.assertNotIn("dict", subject.__dict__)

        inherited = ast.parse(
            "import os\nalias = os.unlink\nalias = os.remove\n"
            "def mutate(destination):\n    relay = alias\n    relay(destination)\n",
            filename="<new-inherited-conflict>",
        )
        error = None
        try:
            subject.generic_mutation_parameter_summaries(
                inherited, "tools/new_uninstrumented_alias_literal.py",
            )
        except AssertionError as caught:
            error = caught
        self.assertIsNotNone(error)
        self.assertEqual(error.args, ("WDISC_UNRESOLVED: ambiguous mutation alias", "relay"))
        self.assertTrue(
            _error_from_original_function(error, subject.generic_mutation_parameter_summaries),
        )
        self.assertIs(subject._GENERIC_MUTATION_SUMMARY_CACHE, cache)
        self.assertEqual(tuple(cache.items()), before_cache)
        self.assertIs(subject._GOVERNED_SCRIPT_BASENAMES, before_delegated)
        self.assertIs(subject.ROOT, before_root)
        self.assertNotIn("dict", subject.__dict__)

    def test_unknown_cache_shape_still_refuses_and_preserves_original_slot(self):
        previous = SUBJECT._GOVERNED_SCRIPT_BASENAMES
        unknown = ["not-the-supported-cache-type"]
        SUBJECT._GOVERNED_SCRIPT_BASENAMES = unknown
        try:
            with self.assertRaisesRegex(SourceAdmissionHold, "unknown original delegated cache"):
                _alias_conflict_workflow(_ALIAS_SINGLE, "unknown-cache")
            self.assertIs(unknown, SUBJECT._GOVERNED_SCRIPT_BASENAMES)
            self.assertEqual(["not-the-supported-cache-type"], unknown)
        finally:
            SUBJECT._GOVERNED_SCRIPT_BASENAMES = previous

    def test_existing_set_identity_and_members_survive_original_consumer(self):
        previous = SUBJECT._GOVERNED_SCRIPT_BASENAMES
        original = {"literal-existing-writer.py", "literal-other-writer.py"}
        SUBJECT._GOVERNED_SCRIPT_BASENAMES = original
        before = frozenset(original)
        try:
            facts = [
                _alias_conflict_workflow(source, label)
                for source, label in ((_ALIAS_SINGLE, "single"), (_ALIAS_CONFLICT, "conflict"))
            ]
            self.assertIs(original, SUBJECT._GOVERNED_SCRIPT_BASENAMES)
            self.assertEqual(before, frozenset(original))
            self.assertEqual(["HOLD", "HOLD"], [fact["outcome"] for fact in facts])
            self.assertTrue(all(fact["restored"] for fact in facts))
        finally:
            SUBJECT._GOVERNED_SCRIPT_BASENAMES = previous

    def test_real_predecessor_then_original_complete_consumer_in_one_interpreter(self):
        previous = SUBJECT._GOVERNED_SCRIPT_BASENAMES
        try:
            self.assertTrue(previous is None or type(previous) is set)
            previous_members = frozenset(previous) if previous is not None else None
            predecessor = SUBJECT.MonitorWriterQuiesceWorkflowTests(
                "test_literal_reflected_os_replace_is_not_an_undiscovered_writer"
            )
            output = io.StringIO()
            first = unittest.TextTestRunner(stream=output, verbosity=2).run(
                unittest.TestSuite([predecessor]),
            )
            self.assertTrue(first.wasSuccessful(), output.getvalue())
            original = SUBJECT._GOVERNED_SCRIPT_BASENAMES
            self.assertIs(type(original), set)
            if previous is not None:
                self.assertIs(previous, original)
                self.assertEqual(previous_members, frozenset(previous))
            before = frozenset(original)
            successor = AliasClosureAndCacheClassifierTests(
                "test_governed_conflicting_alias_cannot_disappear_before_real_classifier"
            )
            second = unittest.TextTestRunner(stream=output, verbosity=2).run(
                unittest.TestSuite([successor]),
            )
            self.assertIs(original, SUBJECT._GOVERNED_SCRIPT_BASENAMES)
            self.assertEqual(before, frozenset(original))
            self.assertTrue(second.wasSuccessful(), output.getvalue())
        finally:
            SUBJECT._GOVERNED_SCRIPT_BASENAMES = previous


# ---------------------------------------------------------------------------
# 8. Lexical scope directives, parameter/return flow, routing chains, and
#    unknown formal callees (#25, #26, #27, #28, #29, #30, #31, #32, #33, #36)
# ---------------------------------------------------------------------------

class LexicalScopeAndFlowConsumerClassifierTests(unittest.TestCase):
    def test_nonlocal_nearest_benign_binding_blocks_farther_mutator(self):
        fact = _consume_isolated_literal(
            "import os\n"
            "def outer():\n"
            "    def remove(destination):\n"
            "        os.unlink(destination)\n"
            "    def middle():\n"
            "        def remove(destination):\n"
            "            return None\n"
            "        def publish():\n"
            "            nonlocal remove\n"
            "            remove('01-global.yaml')\n"
            "        return publish\n"
            "    return middle\n",
            "tools/new_owned_directive_boundary_literal.py",
            "nonlocal-nearest",
            trigger_sinks={"publish"},
        )
        self.assertTrue(fact["cache_restored"])
        self.assertEqual(fact["discovered"], [])
        self.assertEqual(fact["outcome"], "EMPTY")

    def test_global_benign_module_binding_blocks_enclosing_mutator(self):
        fact = _consume_isolated_literal(
            "import os\n"
            "def remove(destination):\n"
            "    return None\n"
            "def outer():\n"
            "    def remove(destination):\n"
            "        os.unlink(destination)\n"
            "    def publish():\n"
            "        global remove\n"
            "        remove('01-global.yaml')\n"
            "    return publish\n",
            "tools/new_owned_directive_boundary_literal.py",
            "global-module",
            trigger_sinks={"publish"},
        )
        self.assertTrue(fact["cache_restored"])
        self.assertEqual(fact["discovered"], [])
        self.assertEqual(fact["outcome"], "EMPTY")

    def test_class_method_does_not_overwrite_original_module_function(self):
        subject = _require_subject_functions("production_functions")
        control = ast.parse(
            "def emit():\n    return None\n"
            "class Display:\n    def show(self):\n        return None\n",
            filename="<new-global-owner-control>",
        )
        self.assertIs(subject.production_functions(control)["emit"], control.body[0])
        collision = ast.parse(
            "def emit():\n    return None\n"
            "class Display:\n    def emit(self):\n        return None\n",
            filename="<new-global-owner-collision>",
        )
        module_function = collision.body[0]
        class_method = collision.body[1].body[0]
        self.assertIsNot(module_function, class_method)
        self.assertIs(subject.production_functions(collision)["emit"], module_function)

    def test_colliding_class_writer_still_reaches_real_failclosed_consumer(self):
        control = _consume_isolated_literal(
            "import os\n"
            "class Writer:\n"
            "    def emit(self):\n"
            "        destination = '01-global.yaml'\n"
            "        os.unlink(destination)\n"
            "def entry():\n"
            "    owner = Writer()\n"
            "    owner.emit()\n",
            "tools/new_owned_function_literal.py",
            "unique-class",
            trigger_sinks=None,
            require_nonempty_outcome=True,
        )
        self.assertTrue(control["cache_restored"])
        self.assertEqual(control["outcome"], "HOLD")
        collision = _consume_isolated_literal(
            "import os\n"
            "class Writer:\n"
            "    def emit(self):\n"
            "        destination = '01-global.yaml'\n"
            "        os.unlink(destination)\n"
            "class Display:\n"
            "    def emit(self):\n"
            "        return None\n"
            "def entry():\n"
            "    owner = Writer()\n"
            "    owner.emit()\n",
            "tools/new_owned_function_literal.py",
            "colliding-class",
            trigger_sinks=None,
            require_nonempty_outcome=True,
        )
        self.assertTrue(collision["cache_restored"])
        self.assertEqual(collision["outcome"], "HOLD")

    def test_nested_global_caller_cannot_lose_original_module_mutator(self):
        fact = _consume_isolated_literal(
            "import os\n"
            "def remove(destination):\n"
            "    os.unlink(destination)\n"
            "def build():\n"
            "    def publish():\n"
            "        global remove\n"
            "        remove('01-global.yaml')\n"
            "    return publish\n",
            "tools/new_owned_nested_global_literal.py",
            "nested-global",
            trigger_sinks={"publish"},
            require_nonempty_outcome=True,
        )
        self.assertTrue(fact["cache_restored"])
        self.assertEqual(fact["outcome"], "HOLD")

    def test_nested_parameter_writer_keeps_governed_caller_or_holds(self):
        fact = _consume_isolated_literal(
            "import os\n"
            "def publish():\n"
            "    def remove(destination):\n"
            "        os.unlink(destination)\n"
            "    remove('01-global.yaml')\n",
            "tools/new_owned_parameter_writer_literal.py",
            "nested-helper",
            trigger_sinks={"publish"},
            require_nonempty_outcome=True,
        )
        self.assertTrue(fact["cache_restored"])
        self.assertEqual(fact["outcome"], "HOLD")

    def test_module_parameter_writer_survives_same_named_class_method(self):
        fact = _consume_isolated_literal(
            "import os\n"
            "def remove(destination):\n"
            "    os.unlink(destination)\n"
            "class Display:\n"
            "    def remove(self, destination):\n"
            "        return None\n"
            "def publish():\n"
            "    remove('01-global.yaml')\n",
            "tools/new_owned_parameter_writer_literal.py",
            "module-class-collision",
            trigger_sinks={"publish"},
            require_nonempty_outcome=True,
        )
        self.assertTrue(fact["cache_restored"])
        self.assertEqual(fact["outcome"], "HOLD")

    def test_unrelated_owner_return_cannot_taint_local_benign_resolver(self):
        fact = _consume_isolated_literal(
            "from pathlib import Path\n"
            "def unrelated():\n"
            "    def resolve_target():\n"
            "        return Path('01-global.yaml')\n"
            "    return None\n"
            "def publish():\n"
            "    def resolve_target():\n"
            "        return Path('staging.txt')\n"
            "    target = resolve_target()\n"
            "    target.write_text('updated')\n",
            "tools/new_owned_return_boundary_literal.py",
            "unrelated-owner",
            trigger_sinks={"publish"},
        )
        self.assertTrue(fact["cache_restored"])
        self.assertEqual(fact["discovered"], [])
        self.assertEqual(fact["outcome"], "EMPTY")

    def test_unused_governed_return_cannot_taint_independent_staging_target(self):
        fact = _consume_isolated_literal(
            "from pathlib import Path\n"
            "def publish():\n"
            "    def resolve_target():\n"
            "        return Path('01-global.yaml')\n"
            "    unused = resolve_target()\n"
            "    target = Path('staging.txt')\n"
            "    target.write_text('updated')\n",
            "tools/new_owned_return_boundary_literal.py",
            "unused-return",
            trigger_sinks={"publish"},
        )
        self.assertTrue(fact["cache_restored"])
        self.assertEqual(fact["discovered"], [])
        self.assertEqual(fact["outcome"], "EMPTY")

    def test_module_resolver_preserves_governed_writer_control(self):
        fact = _consume_isolated_literal(
            "from pathlib import Path\n"
            "def resolve_target():\n"
            "    return Path('01-global.yaml')\n"
            "def publish():\n"
            "    target = resolve_target()\n"
            "    target.write_text('updated')\n",
            "tools/new_owned_return_writer_literal.py",
            "module-return",
            trigger_sinks={"publish"},
            require_nonempty_outcome=True,
        )
        self.assertTrue(fact["cache_restored"])
        self.assertEqual(fact["outcome"], "HOLD")

    def test_nested_resolver_cannot_hide_governed_writer(self):
        fact = _consume_isolated_literal(
            "from pathlib import Path\n"
            "def publish():\n"
            "    def resolve_target():\n"
            "        return Path('01-global.yaml')\n"
            "    target = resolve_target()\n"
            "    target.write_text('updated')\n",
            "tools/new_owned_return_writer_literal.py",
            "nested-return",
            trigger_sinks={"publish"},
            require_nonempty_outcome=True,
        )
        self.assertTrue(fact["cache_restored"])
        self.assertEqual(fact["outcome"], "HOLD")

    def test_unused_declared_return_cannot_route_before_destination_use(self):
        fact = _consume_isolated_literal(
            "from pathlib import Path\n"
            "def publish():\n"
            "    global missing\n"
            "    governed_unused = Path('01-global.yaml')\n"
            "    value = missing()\n"
            "    target = Path('staging.txt')\n"
            "    target.write_text('updated')\n",
            "tools/new_scope_routing_boundaries_literal.py",
            "unused-missing",
            trigger_sinks={"publish"},
        )
        self.assertTrue(fact["cache_restored"])
        self.assertEqual(fact["outcome"], "EMPTY")

    def test_nonlocal_through_global_must_be_unsupported_ast_hold(self):
        fact = _consume_isolated_literal(
            "import os\n"
            "def remove(destination):\n"
            "    return None\n"
            "def outer():\n"
            "    def remove(destination):\n"
            "        os.unlink(destination)\n"
            "    def middle():\n"
            "        global remove\n"
            "        def publish():\n"
            "            nonlocal remove\n"
            "            remove('01-global.yaml')\n"
            "        return publish\n"
            "    return middle\n",
            "tools/new_scope_routing_boundaries_literal.py",
            "unsupported-chain",
            trigger_sinks={"publish"},
        )
        self.assertTrue(fact["cache_restored"])
        self.assertEqual(fact["outcome"], "HOLD")

    def test_global_module_mutator_keeps_governed_caller_control(self):
        fact = _consume_isolated_literal(
            "import os\n"
            "def remove(destination):\n"
            "    os.unlink(destination)\n"
            "def publish():\n"
            "    global remove\n"
            "    remove('01-global.yaml')\n",
            "tools/new_owned_scope_directive_literal.py",
            "global-control",
            trigger_sinks={"publish"},
            require_nonempty_outcome=True,
        )
        self.assertTrue(fact["cache_restored"])
        self.assertEqual(fact["outcome"], "HOLD")

    def test_nonlocal_owned_mutator_cannot_become_empty_safe(self):
        fact = _consume_isolated_literal(
            "import os\n"
            "def build():\n"
            "    def remove(destination):\n"
            "        os.unlink(destination)\n"
            "    def publish():\n"
            "        nonlocal remove\n"
            "        remove('01-global.yaml')\n"
            "    return publish\n",
            "tools/new_owned_scope_directive_literal.py",
            "nonlocal-owned",
            trigger_sinks={"publish"},
            require_nonempty_outcome=True,
        )
        self.assertTrue(fact["cache_restored"])
        self.assertEqual(fact["outcome"], "HOLD")

    def test_unrelated_owner_mutator_cannot_taint_unique_local_benign_helper(self):
        fact = _consume_isolated_literal(
            "import os\n"
            "def unrelated():\n"
            "    def remove(destination):\n"
            "        os.unlink(destination)\n"
            "    return None\n"
            "def publish():\n"
            "    def remove(destination):\n"
            "        return None\n"
            "    remove('01-global.yaml')\n",
            "tools/new_owned_scope_boundary_literal.py",
            "unrelated-owner",
            trigger_sinks={"publish", "remove"},
        )
        self.assertTrue(fact["cache_restored"])
        self.assertEqual(fact["discovered"], [])
        self.assertEqual(fact["outcome"], "EMPTY")
        self.assertFalse(fact["original_scanner_unresolved"])
        self.assertFalse(fact["classifier_called"])
        self.assertFalse(fact["original_classifier_error"])

    def test_actual_scope_repeated_mutating_definition_cannot_be_empty_safe(self):
        fact = _consume_isolated_literal(
            "import os\n"
            "def publish():\n"
            "    def remove(destination):\n"
            "        os.unlink(destination)\n"
            "    def remove(destination):\n"
            "        return None\n"
            "    remove('01-global.yaml')\n",
            "tools/new_owned_scope_boundary_literal.py",
            "repeated-local",
            trigger_sinks={"publish", "remove"},
        )
        self.assertTrue(fact["cache_restored"])
        self.assertEqual(fact["outcome"], "HOLD")

    def test_unknown_formal_governed_call_cannot_be_empty_safe(self):
        fact = _consume_isolated_literal(
            "import os\n"
            "def build():\n"
            "    def remove(destination):\n"
            "        os.unlink(destination)\n"
            "    def publish(remove):\n"
            "        remove('01-global.yaml')\n"
            "    return publish\n",
            "tools/new_unknown_formal_callee_literal.py",
            "unknown-formal",
            trigger_sinks={"publish"},
        )
        self.assertTrue(fact["cache_restored"])
        self.assertEqual(fact["outcome"], "HOLD")


if __name__ == "__main__":
    unittest.main()
