"""WP11 W1/W2. No ETH service or network; analyzer runs before each page refresh."""
import contextlib
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import sys
import tempfile
import unittest
from unittest import mock

from test_cases.native_cpld_physical_io import owned_test_root
from test_cases.test_issue_tracker_sync_workflow import info_text, write_tar
from test_cases.test_xlsx_zero_row_fail_closed import load_module, prepare_runtime, invoke_main
from test_cases import test_xlsx_zero_row_fail_closed as direct_fixture

ROOT = Path(__file__).resolve().parents[1]
# Only public source modules; artifacts and rule bytes are made by prepare_runtime.
FILES = ("monitor/generate-monitor-html.py", "monitor/tools/dot_to_html.py",
         "monitor/templates/monitor_app.js", "monitor/templates/monitor_shell.html",
         "monitor/templates/monitor_styles.css", "monitor/templates/topology_viewer.html",
         "ztp/config/cumulus/template/P2P/b-xlsx_to_dot.py", "ztp/tools/dynamic_air_inventory.py",
         "ztp/tools/config_sync_authority.py", "ztp/tools/topology_rules.py", "ztp/tools/ib_topology_provenance.py",
         "tools/project_contract.py", "tools/project_pointer.py", "tools/p2p_project_rules.py",
         "tools/device_identity.py", "tools/log_rotation.py", "tools/deployment_lock.py",
         "tools/finished_project_state.py", "tools/ztp_service_runtime.py", "tools/operator_identity.py",
         "ethernet/monitor/post-collect.py", "tools/lldp-analyze-tool/analyze_lldp.py",
         "tools/lldp-analyze-tool/build_report.py", "tools/lldp-analyze-tool/04-lldp-device-aliases.json")

class EthernetPageProducts(unittest.TestCase):
    def setUp(self):
        # Keep the real page reader in both the package and sys.modules when
        # the staged page's temporary module cache is restored.
        from ztp.tools.ib_topology_provenance import ProvenanceError
        self.page_reader_error = ProvenanceError
        t = tempfile.TemporaryDirectory(dir=owned_test_root())
        self.addCleanup(t.cleanup)
        self.root = Path(t.name).resolve()
        (self.root / ".deployment.lock").touch(mode=0o644)  # normal project already passed load
        self.paths = prepare_runtime(self.root, direct_fixture.XlsxFailClosedDirectTests._linked_workbook)
        self.paths["port_map"].write_bytes(b"[Eth-SW]\nP1,swp11\n")
        self.project = self.paths["output"].parent
        for name in FILES:
            dest = self.root / name
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(ROOT / name, dest)
        monitor = self.root / "monitor"
        (monitor / "99-output-p2p").symlink_to(self.paths["output"])
        other = self.root / "ztp/config/nvos/template/P2P"
        other.mkdir(parents=True)
        (other / "p2p.xlsx").symlink_to(self.project / "p2p.xlsx")
        (other / "output-p2p").symlink_to(self.paths["output"])
        before = sys.path[:]
        self.addCleanup(lambda: sys.path.__setitem__(slice(None),before))
        cache = mock.patch.dict(sys.modules)
        cache.start()
        self.addCleanup(cache.stop)
        sys.modules.pop("_http_v5_eth_converter", None)
        self.page = load_module("w12_fixture_page", monitor/"generate-monitor-html.py")
        import finished_project_state
        state = mock.patch.object(finished_project_state,"FINISH_STATE_ROOT",self.root/"absent-finish-state")
        state.start()
        self.addCleanup(state.stop)
        self.leaves = tuple(self.paths["output"] / ("rack-links"+suffix) for suffix in
                           ("-lldpq.dot","-description-intent.json","-splitter-profiles.json"))

    def produce(self):
        why = self.page._generate_page_lldpq("prod", {"production":[{"hostname":"leaf01"}]})
        self.assertIsNone(why,why)
        return tuple(p.read_bytes() for p in self.leaves)

    def test_page_conversion_preserves_other_outputs_without_cli_side_effects(self):
        # D6 concerns conversion, before the separate diagram-to-HTML refresh.
        output = self.paths["output"]
        preserved = {output / name: ("prior " + name).encode() for name in (
            "other-lldpq.dot", "other-description-intent.json", "other-splitter-profiles.json",
            "rack-links-air.dot", "p2p-air.json", "rack-links-air.html", "rack-links-lldpq.html",
        )}
        for path, data in preserved.items():
            path.write_bytes(data)

        name = "_http_v5_eth_converter"
        converter = load_module(name, self.paths["p2p_dir"] / "b-xlsx_to_dot.py")
        forbidden = ("stop_native_ztp_monitors", "_remove_stale_workbook_outputs",
                     "generate_air_dot", "generate_air_json", "_timed_input")
        with mock.patch.dict(sys.modules, {name: converter}), \
                mock.patch.object(converter, "publish_lldpq_products", wraps=converter.publish_lldpq_products) as publish, \
                mock.patch.multiple(converter, **{key: mock.DEFAULT for key in forbidden}) as guards:
            dot, _, _ = self.produce()
            publish.assert_called_once()
            for key in forbidden:
                guards[key].assert_not_called()
        self.assertIn(b'"leaf01":"swp11"', dot)
        self.assertEqual(preserved, {p: p.read_bytes() for p in output.iterdir() if p not in self.leaves})

    def test_page_missing_devices_csv_after_eth_selection_cannot_publish(self):
        # Without a CSV the full refresh filters out archived devices before
        # conversion. Exercise the input gate with an already selected host too.
        self.paths["devices"].unlink()
        reason = self.page._generate_page_lldpq("prod", {"production": [{"hostname": "leaf01"}]})
        self.assertIn("02-devices_config.csv", reason)
        self.assertEqual([], list(self.paths["output"].iterdir()))

    def test_page_without_a_load_lock_does_not_create_the_lock_or_eth_products(self):
        lock = self.root / ".deployment.lock"
        lock.unlink()  # this case specifically models a project before its first load
        self.assertEqual([], list(self.paths["output"].iterdir()))
        reason = self.page._generate_page_lldpq("prod", {"production":[{"hostname":"leaf01"}]})
        self.assertFalse(os.path.lexists(lock), "only load may create this lock")
        self.assertEqual("部署锁不存在（本项目尚未 load），本次不生成", reason)
        self.assertNotIn("_http_v5_eth_converter", sys.modules)
        self.assertEqual([], list(self.paths["output"].iterdir()))

    def test_page_publishes_missing_then_replaces_existing_products_with_their_modes(self):
        self.assertNotEqual(os.geteuid(), 0)
        directory = self.paths["output"]
        pstat = directory.stat()
        def metadata(leaf):
            s = leaf.stat()
            return (s.st_uid, s.st_gid, s.st_mode & 0o7777)
        self.assertTrue(all(not leaf.exists() for leaf in self.leaves))
        original = self.produce()
        self.assertEqual([(pstat.st_uid, pstat.st_gid, 0o644)] * 3,
                         [metadata(leaf) for leaf in self.leaves])
        for leaf in self.leaves:
            leaf.chmod(0o640)
        self.leaves[-1].write_bytes(b"{}\n")  # invalidate only the public splitter sidecar
        old_inodes = [leaf.stat().st_ino for leaf in self.leaves]
        self.assertEqual(original, self.produce())
        self.assertTrue(all(leaf.stat().st_ino != old for leaf, old in zip(self.leaves, old_inodes)))
        self.assertEqual([(pstat.st_uid, pstat.st_gid, 0o640)] * 3,
                         [metadata(leaf) for leaf in self.leaves])

    def test_same_self_link_workbook_requires_the_same_air_policy_on_page_and_cli(self):
        # D1: no --mini; the selected policy exempts exactly one normalized self-link.
        from openpyxl import load_workbook

        selected = (self.project / "p2p.xlsx").resolve(strict=True)
        book = load_workbook(selected)
        try:
            sheet = book["TAN-Links"]
            sheet["C3"] = "leaf01"
            sheet["D3"] = "P2"
            sheet.append(["leaf01", "P3", "leaf02", "P1"])
            book.save(selected)
        finally:
            book.close()
        digest = hashlib.sha256(selected.read_bytes()).hexdigest()
        self.paths["port_map"].write_text("[Eth-SW]\nP1,swp11\nP2,swp12\nP3,swp13\n", encoding="utf-8")
        policy = self.project / "03-air-topology-policy.json"
        rule = {"scope": "air",
                "match": [{"device": "leaf01", "port": "swp11"}, {"device": "leaf01", "port": "swp12"}],
                "replacement": [{"device": "leaf01", "port": "swp11"}, {"device": "leaf02", "port": "swp12"}]}
        policy.write_text(json.dumps({"link_rewrites": [rule]}) + "\n", encoding="utf-8")
        cli = load_module("w12_d1_real_cli", self.paths["p2p_dir"] / "b-xlsx_to_dot.py")
        self.assertEqual(cli.HTTP_ROOT, self.root)
        reason = ("P2P 存在 1 条自连接、重复或端口冲突记录；不会排除后继续生成：\n"
                  "  [自连接] 记录 #1: leaf01:P1 -- leaf01:P2")
        generated = {}
        for enabled in (True, False):
            if not enabled:
                policy.unlink()
            for entry in ("page", "cli"):
                with self.subTest(policy_present=enabled, entry=entry):
                    # Force generation for each entry; a prior green must not exercise the page cache.
                    for leaf in self.leaves:
                        if leaf.exists():
                            leaf.unlink()
                    if entry == "page":
                        why = self.page._generate_page_lldpq("prod", {"production": [{"hostname": "leaf01"}]})
                        self.assertEqual(why, None if enabled else reason)
                    else:
                        args = [str(cli.__file__), "-y", "--deployment-scope", "prod"]
                        if enabled:
                            args.extend(["--air-link-policy", str(policy)])
                        stdout, stderr = io.StringIO(), io.StringIO()
                        # Project-bound production lock and real converter; never stop a host service.
                        with mock.patch.object(sys, "argv", args), mock.patch.object(cli, "stop_native_ztp_monitors"), \
                                contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                            if enabled:
                                cli.main()
                            else:
                                with self.assertRaises(SystemExit) as refused:
                                    cli.main()
                                self.assertEqual(refused.exception.code, 1)
                        if not enabled:
                            self.assertEqual(stderr.getvalue().splitlines()[-2:], ("[ERROR] " + reason).splitlines())
                    self.assertEqual(hashlib.sha256(selected.read_bytes()).hexdigest(), digest)
                    if enabled:
                        generated[entry] = tuple(leaf.read_bytes() for leaf in self.leaves)
                        self.assertIn(b'"leaf01":"swp13" -- "leaf02":"swp11"', generated[entry][0])
                    else:
                        self.assertFalse(any(leaf.exists() for leaf in self.leaves))
        if len(generated) == 2:  # A missing successful arm was already reported by its subtest.
            self.assertEqual(generated["page"], generated["cli"])


    def test_same_input_page_and_original_cli_publish_identical_triplet(self):
        # The selected workbook can legitimately be in the operator's p2p/ subdirectory.
        selected=self.project/"p2p.xlsx"
        subdir=self.project/"p2p"
        subdir.mkdir()
        selected.resolve().rename(subdir/"rack-links.xlsx")
        selected.unlink()
        selected.symlink_to("p2p/rack-links.xlsx")
        original = self.paths["inventory"].read_bytes()
        from test_cases.v5r_converter_launch_guard import no_converter_children
        with no_converter_children():
            page = self.produce()  # the independent CLI reference below stays unwrapped
        self.assertEqual(set(self.leaves),set(self.paths["output"].iterdir()))
        for leaf in self.leaves:
            leaf.unlink()
        err, stdout, stderr = invoke_main(self.paths, ["-y","--deployment-scope","prod"])
        self.assertIsNone(err,(stdout,stderr))
        self.assertEqual(page,tuple(p.read_bytes() for p in self.leaves))
        self.assertEqual(original,self.paths["inventory"].read_bytes())
        sidecar = json.loads(page[2])
        for key,p in (("workbook",self.project/"p2p.xlsx"),("inventory",self.paths["inventory"]),
                      ("port_mapping",self.paths["port_map"]),("lldpq",self.leaves[0])):
            self.assertEqual(hashlib.sha256(p.read_bytes()).hexdigest(), sidecar[key+"_sha256"])
        counts = self.page.load_planned_ports(self.paths["output"],self.project/"p2p.xlsx")["eth"]["counts"]
        self.assertEqual({"leaf01":1,"leaf02":1},counts)

    def test_refresh_repairs_the_plan_for_next_analyzer_cycle_not_the_one_already_read(self):
        post = load_module("w12_post", self.root/"ethernet/monitor/post-collect.py")
        post.OUTPUT_DIR.symlink_to(self.paths["output"],target_is_directory=True)
        (self.root/"monitor/02-devices_config.csv").symlink_to(self.paths["devices"])
        with self.paths["devices"].open("a",encoding="utf-8") as stream:
            stream.write("leaf01,eth,tan-leaf,192.0.2.11,,,,,,,\nleaf02,eth,tan-leaf,192.0.2.12,,,,,,,\n")
        self.leaves[0].write_bytes(b'"leaf01":"swp7" -- "leaf02":"swp7"\n')
        archive = self.root / "monitor/ethernet/eth-info/20261201-0200-prod.tar.gz"
        archive.parent.mkdir(parents=True)
        write_tar(archive,{"leaf01.info":info_text([("swp11","up","leaf02","swp11")]),
                           "leaf02.info":info_text([("swp11","up","leaf01","swp11")])})
        calls = []
        run = post.run_command
        def observed(command):
            if command[1] == str(post.HTML_GENERATOR):
                # Only the machine-wide finish-state location is relocated. The same real
                # page, argv, writer lock, project binding, renderer and files are used.
                boot = ("import runpy,sys;from pathlib import Path;"
                        "s=sys.argv.pop(1);root=Path(s).resolve().parents[1];"
                        "sys.path[:0]=[str(root/'tools'),str(root)];import finished_project_state as f;"
                        "f.FINISH_STATE_ROOT=root/'absent-finish-state';sys.argv[0]=s;"
                        "runpy.run_path(s,run_name='__main__')")
                response = run([command[0],"-B","-c",boot,*command[1:]])
            else:
                self.assertEqual(str(post.ANALYZER),command[1])
                response = run(command)
            calls.append((Path(command[1]).name,response.returncode))
            return response
        with mock.patch.object(post,"run_command",side_effect=observed):
            for cycle in range(2):
                logs = io.StringIO()
                with contextlib.redirect_stdout(logs):
                    result = post.main(["--archive",str(archive),"--environment","prod"])
                self.assertEqual(0,result,logs.getvalue())
                self.assertTrue((self.root/"monitor/monitor.html").is_file())
                counts=self.page.load_planned_ports(self.paths["output"],self.project/"p2p.xlsx")["eth"]["counts"]
                self.assertEqual({"leaf01":1,"leaf02":1},counts,logs.getvalue())
        self.assertEqual([("analyze_lldp.py",1),("generate-monitor-html.py",0),
                          ("analyze_lldp.py",0),("generate-monitor-html.py",0)],calls)

    def _double_fault_entry(self, entry):
        import inspect
        import textwrap
        from test_cases import test_monitor_switch_status_view as view
        page = entry == "page"
        directory = self.paths["output"]
        old = {leaf.name: ("public old " + leaf.name).encode() for leaf in self.leaves}
        for leaf in self.leaves:
            leaf.write_bytes(old[leaf.name])
        if page:
            (self.root / "monitor/02-devices_config.csv").symlink_to(self.paths["devices"])
            with self.paths["devices"].open("a", encoding="utf-8") as stream:
                stream.write("leaf01,eth,tan-leaf,192.0.2.11,,,,,,,\nleaf02,eth,tan-leaf,192.0.2.12,,,,,,,\n")
            write_tar(self.root / "monitor/ethernet/eth-info/20261201-0200-prod.tar.gz",
                      {name + ".info": view.info_text("ETH", interfaces=view.eth_ports(1)).encode()
                       for name in ("leaf01", "leaf02")})
        # Same public temp project, real CLI / normal page. Fault only the specified
        # directory-FD operations. CLI's normal earlier stale-file cleanup stays real.
        def driver():
            import os, runpy, sys
            from pathlib import Path
            root, directory, script = map(Path, sys.argv[1:4])
            entry, dot, intent = sys.argv[4:7]
            sys.argv = [str(script)] + sys.argv[7:]
            sys.path[:0] = [str(root/"tools"), str(root)]
            import finished_project_state as state
            state.FINISH_STATE_ROOT = root/"absent-finish-state"
            if entry == "cli":
                import ztp_service_runtime as services
                services.stop_native_ztp_monitors = lambda *a: None
            original_replace, original_unlink = os.replace, os.unlink
            out = directory.stat()
            events = []
            def target(fd):
                return fd is not None and os.path.samestat(os.fstat(fd), out)
            def replace(src, dst, *args, **kw):
                if target(kw.get("dst_dir_fd")) and target(kw.get("src_dir_fd")):
                    if os.fsdecode(src).endswith(".new.tmp") and dst in (dot, intent):
                        events.append("D7B pub " + dst)
                        if dst == intent:
                            raise OSError("D7B injection: second publication")
                    if os.fsdecode(src).endswith(".keep.tmp") and dst == dot:
                        events.append("D7B restore keep " + dst)
                        raise OSError("D7B injection: first restoration")
                return original_replace(src, dst, *args, **kw)
            def unlink(path, *args, **kw):
                if entry == "cli" and path == dot and target(kw.get("dir_fd")):
                    events.append("D7B restore unlink " + dot)
                    raise OSError("D7B injection: first restoration")
                return original_unlink(path, *args, **kw)
            os.replace, os.unlink = replace, unlink
            try:
                runpy.run_path(str(script), run_name="__main__")
            finally:
                # The real page suppresses converter stdout during publication.
                # Emit the test-only route trace after it relinquishes the streams.
                for event in events:
                    print(event, flush=True)
        post = load_module("d7b_local_command", self.root/"ethernet/monitor/post-collect.py")
        script = self.root/"monitor/generate-monitor-html.py" if page else self.paths["p2p_dir"]/"b-xlsx_to_dot.py"
        flags = ["--prod"] if page else ["-y", "--deployment-scope", "prod"]
        result = post.run_command([sys.executable, "-B", "-c", textwrap.dedent(inspect.getsource(driver))+"\ndriver()",
                                   str(self.root), str(directory), str(script), entry,
                                   self.leaves[0].name, self.leaves[1].name, *flags])
        diagnostic = result.stdout + result.stderr
        self.assertEqual(0 if page else 1, result.returncode, diagnostic)
        dot, intent, splitter = self.leaves
        self.assertEqual(["D7B pub "+dot.name, "D7B pub "+intent.name,
                          ("D7B restore keep " if page else "D7B restore unlink ")+dot.name],
                         [line for line in result.stdout.splitlines() if line.startswith("D7B ")], diagnostic)
        errors = self.page.LOG_FILE.read_text() if page else result.stderr
        for message in ("D7B injection: second publication", "D7B injection: first restoration", "复原未完成"):
            self.assertIn(message, errors)
        self.assertNotEqual(old[dot.name], dot.read_bytes())  # injected restoration did not take place
        # Only the first staged payload was installed. Both unused ones must survive this transaction.
        intent_new, = directory.glob("."+intent.name+".*.new.tmp")
        token = intent_new.name[len(intent.name)+2:-len(".new.tmp")]
        self.assertRegex(token, r"^[0-9a-f]{24}$")
        self.assertEqual(
            {"."+intent.name+"."+token+".new.tmp", "."+splitter.name+"."+token+".new.tmp"},
            {p.name for p in directory.glob(".*.new.tmp")},
        )  # no staged DOT remains; both retained leaves belong to this run
        if page:
            for leaf in self.leaves:
                keep, = directory.glob("."+leaf.name+".*.keep.tmp")
                self.assertEqual(old[leaf.name], keep.read_bytes())
                self.assertIn(keep.name, errors)
            for untouched in (intent, splitter):
                self.assertEqual(old[untouched.name], untouched.read_bytes())
            doc = view.parse_html((self.root/"monitor/monitor.html").read_text())
            cell = view.interface_cell(view.row_for(doc, "leaf01"))
            self.assertEqual("—", view.interface_numbers(cell)[0].split("/")[1])
            self.assertIn("复原未完成", cell.attrs.get("title", ""))
        else:
            # §3.3 F: no old target at publication; the failed unlink is the
            # actual rollback here, never a fabricated .keep.tmp restoration.
            self.assertFalse(intent.exists())
            self.assertFalse(splitter.exists())
            self.assertEqual([], list(directory.glob(".*.keep.tmp")))

    def test_eth_page_double_publication_fault_keeps_old_copy_and_reports_unavailable(self):
        self._double_fault_entry("page")

    def test_eth_cli_double_publication_fault_reports_failed_new_target_rollback(self):
        self._double_fault_entry("cli")

    def _install_public_eth_snapshot(self, names):
        from test_cases import test_monitor_switch_status_view as view

        (self.root / "monitor/02-devices_config.csv").symlink_to(self.paths["devices"])
        with self.paths["devices"].open("a", encoding="utf-8") as stream:
            for index, name in enumerate(names, 11):
                stream.write(f"{name},eth,tan-leaf,192.0.2.{index},,,,,,,\n")
        write_tar(self.root / "monitor/ethernet/eth-info/20261201-0200-prod.tar.gz",
                  {name + ".info": view.info_text("ETH", interfaces=view.eth_ports(1)).encode()
                   for name in names})

    def test_page_reports_ib_converters_own_provenance_error_and_renders_eth(self):
        self._check_ib_converter_error("ProvenanceError", "D18: IB source no longer matches")

    def test_page_reports_ib_converters_own_conversion_error_and_renders_eth(self):
        self._check_ib_converter_error("ConversionError", "D18: invalid IB worksheet")

    def _check_ib_converter_error(self, error_name, reason):
        from test_cases import test_monitor_switch_status_view as view

        self._install_public_eth_snapshot(("leaf01", "leaf02"))
        with self.paths["devices"].open("a", encoding="utf-8") as devices:
            devices.write("ib01,ib,NA,192.0.2.13,,,,,,,\n")
        ib_csv = self.root / "infiniband/monitor/ib.csv"
        ib_csv.parent.mkdir(parents=True)
        ib_csv.symlink_to(self.paths["devices"])
        write_tar(self.root / "monitor/infiniband/ib-info/20261201-0200-prod.tar.gz",
                  {"ib01.info": view.info_text("IB", interfaces=view.ib_ports(1, 0)).encode()})
        script = "ztp/config/nvos/template/P2P/p2p-to-validation.py"
        for name in (script, "tools/hostname_ranges.py"):
            shutil.copyfile(ROOT / name, self.root / name)

        # Only the build fails. Use the staged converter's exception classes, not the
        # page reader's independently imported ProvenanceError or a generic substitute.
        with mock.patch.dict(sys.modules), mock.patch.object(sys, "path", list(sys.path)):
            sys.modules.pop("ib_topology_provenance", None)
            converter = load_module("_http_v5_ib_converter", self.root / script)
            self.assertIsNot(converter.ProvenanceError, self.page_reader_error)
            sys.modules["_http_v5_ib_converter"] = converter
            error = getattr(converter, error_name)(reason)
            with mock.patch.object(converter, "build_cvt", side_effect=error) as build:
                self.page.main(scope="prod")
            build.assert_called_once()

        doc = view.parse_html((self.root / "monitor/monitor.html").read_text())
        ib = view.interface_cell(view.row_for(doc, "ib01"))
        self.assertEqual("1/—/1", view.interface_numbers(ib)[0])
        self.assertIn("本次未生成：" + reason, ib.attrs.get("title", ""))
        self.assertFalse(any(self.paths["output"].glob("rack-links-cvt.xlsx*")))
        self.assertIn('"leaf01":"swp11"', self.leaves[0].read_text())
        eth = view.interface_cell(view.row_for(doc, "leaf01"))
        self.assertEqual("1", view.interface_numbers(eth)[0].split("/")[1])

    def test_strict_page_rejects_legacy_headers_without_replacing_eth_outputs(self):
        import inspect
        from test_cases import test_monitor_switch_status_view as view

        self._install_public_eth_snapshot(("leaf01", "leaf02"))
        self.produce()  # legitimate old triplet from the original workbook
        def prior():
            return [(p.read_bytes(), p.stat().st_ino, p.stat().st_mtime_ns) for p in self.leaves]
        old = prior()
        direct_fixture.make_legacy_column_workbook((self.project / "p2p.xlsx").resolve(strict=True))
        converter = sys.modules["_http_v5_eth_converter"]
        analyze = converter.analyze_p2p_workbook
        generate = self.page._generate_page_lldpq
        directory = self.paths["output"]
        snapshots = []

        def output_snapshot():
            return {p.relative_to(directory): ("link", os.readlink(p)) if p.is_symlink()
                    else ("file", p.read_bytes()) if p.is_file() else ("other", p.lstat().st_mode)
                    for p in directory.rglob("*")}

        def observe_generation(*args, **kwargs):
            snapshots.append(output_snapshot())
            try:
                return generate(*args, **kwargs)
            finally:
                snapshots.append(output_snapshot())  # before the later diagram HTML stage

        with mock.patch.object(self.page, "_generate_page_lldpq", side_effect=observe_generation), \
                mock.patch.object(converter, "analyze_p2p_workbook", wraps=analyze) as observed, \
                mock.patch.object(converter, "publish_lldpq_products",
                                  wraps=converter.publish_lldpq_products) as publish:
            self.page.main(scope="prod")
        self.assertEqual(2, len(snapshots))
        self.assertEqual(snapshots[0], snapshots[1])  # includes hidden and unrelated entries
        observed.assert_called_once()
        effective = inspect.signature(analyze).bind(*observed.call_args.args, **observed.call_args.kwargs)
        effective.apply_defaults()
        self.assertIs(effective.arguments["legacy_columns"], False)
        publish.assert_not_called()
        self.assertEqual(old, prior())
        reason = "sheet TAN-Legacy: 表头自动检测失败；仅兼容旧工作簿时显式使用 --legacy-columns"
        self.assertTrue(any(line.endswith("[ETH-DOT] 未生成：" + reason)
                            for line in self.page.LOG_FILE.read_text().splitlines()))
        doc = view.parse_html((self.root / "monitor/monitor.html").read_text())
        cell = view.interface_cell(view.row_for(doc, "leaf01"))
        self.assertEqual("—", view.interface_numbers(cell)[0].split("/")[1])
        self.assertIn(reason, cell.attrs.get("title", ""))

    def test_unknown_eth_devices_keep_literal_ports_and_show_unclassified_plan_without_stdin(self):
        from openpyxl import load_workbook
        from test_cases import test_monitor_switch_status_view as view

        self._install_public_eth_snapshot(("leaf01", "leaf02", "amber", "birch"))
        selected = (self.project / "p2p.xlsx").resolve(strict=True)
        book = load_workbook(selected)
        try:
            book["TAN-Links"].append(["amber", "P2", "birch", "P3"])
            book.save(selected)
        finally:
            book.close()
        # Known leaf*: P1 -> swp11. Nothing in the inventory classifies amber or birch.
        # Trap reads and a timed-input/select wait, even if a caller swallows its exception.
        stdin = mock.MagicMock(spec=io.TextIOBase)
        stdin.isatty.return_value = True
        probes = (stdin.read, stdin.readline, stdin.readlines, stdin.fileno, stdin.__iter__)
        for probe in probes:
            probe.side_effect = AssertionError("normal page must not request terminal input")
        with mock.patch.object(sys, "stdin", stdin):
            self.page.main(scope="prod")
        for probe in probes:
            probe.assert_not_called()
        dot = self.leaves[0].read_text()
        for endpoint in ('"leaf01":"swp11"', '"leaf02":"swp11"', '"amber":"P2"', '"birch":"P3"'):
            self.assertIn(endpoint, dot)
        doc = view.parse_html((self.root / "monitor/monitor.html").read_text())
        for name, expected in (("leaf01", "1"), ("leaf02", "1"), ("amber", "—"), ("birch", "—")):
            with self.subTest(device=name):
                cell = view.interface_cell(view.row_for(doc, name))
                self.assertEqual(expected, view.interface_numbers(cell)[0].split("/")[1])
                if expected == "—":
                    self.assertIn("未在01-inventory归类", cell.attrs.get("title", ""))

    def test_page_inventory_drift_after_render_preserves_the_previous_eth_triplet(self):
        from test_cases import test_monitor_switch_status_view as view

        (self.root / "monitor/02-devices_config.csv").symlink_to(self.paths["devices"])
        with self.paths["devices"].open("a", encoding="utf-8") as stream:
            stream.write("leaf01,eth,tan-leaf,192.0.2.11,,,,,,,\nleaf02,eth,tan-leaf,192.0.2.12,,,,,,,\n")
        write_tar(self.root / "monitor/ethernet/eth-info/20261201-0200-prod.tar.gz",
                  {name + ".info": view.info_text("ETH", interfaces=view.eth_ports(1)).encode()
                   for name in ("leaf01", "leaf02")})

        self.produce()  # load the real, origin-checked converter and establish three prior files
        dot, intent, _ = self.leaves
        previous = json.loads(intent.read_bytes())
        previous["source_workbook"] = "previous-public.xlsx"  # normal page must refresh
        intent.write_bytes(json.dumps(previous).encode())
        directory = self.paths["output"]
        old = {p.name: p.read_bytes() for p in self.leaves}
        self.assertEqual(set(old), {p.name for p in directory.iterdir()})
        inventory = self.paths["inventory"]
        before = inventory.read_bytes()
        changed = before + b"\n"
        converter = sys.modules["_http_v5_eth_converter"]
        self.assertEqual(self.paths["p2p_dir"] / "b-xlsx_to_dot.py", Path(converter.__file__))
        publish = converter.publish_lldpq_products
        seen = []
        at_publication_exit = []

        def change_inventory_then_publish(target, payloads, guard):
            # Actual analyze/render completed. Verify the new splitter was computed from the
            # old input before changing that input; do not replace the guard or its exception.
            seen.append((Path(target), json.loads(payloads[2])["inventory_sha256"]))
            inventory.write_bytes(changed)
            try:
                return publish(target, payloads, guard)
            finally:
                at_publication_exit.append({p.name: p.read_bytes() for p in directory.iterdir()})

        with mock.patch.object(converter, "publish_lldpq_products", change_inventory_then_publish):
            self.assertIsNone(self.page.main(scope="prod"))  # normal page finishes, even though ETH cannot publish
        reason = "P2P splitter profile inputs changed during generation; rerun P2P"
        self.assertEqual([(dot, hashlib.sha256(before).hexdigest())], seen)
        self.assertEqual(changed, inventory.read_bytes())
        self.assertEqual([old], at_publication_exit)  # includes all hidden names, before normal diagram HTML
        self.assertEqual(old, {p.name: p.read_bytes() for p in self.leaves})
        self.assertFalse(any(p.name.endswith(".tmp") for p in directory.iterdir()))
        log = self.page.LOG_FILE.read_text().splitlines()
        self.assertTrue(any(line.endswith("[ETH-DOT] 未生成：" + reason) for line in log))
        doc = view.parse_html((self.root / "monitor/monitor.html").read_text())
        cell = view.interface_cell(view.row_for(doc, "leaf01"))
        self.assertEqual("—", view.interface_numbers(cell)[0].split("/")[1])
        self.assertIn(reason, cell.attrs.get("title", ""))
