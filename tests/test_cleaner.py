import json
import tempfile
import unittest
from datetime import timedelta
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
import cleaner


def ok_run(stdout='OK'):
    return SimpleNamespace(returncode=0, stdout=stdout, stderr='')


FAKE_SNAPSHOT = [
    {'name': 'foo.exe', 'pid': 42, 'path': r'C:\Apps\foo.exe'},
    {'name': 'bar.exe', 'pid': 43, 'path': r'C:\Apps\bar.exe'},
    {'name': 'steam.exe', 'pid': 44, 'path': r'C:\Program Files\Steam\steam.exe'},
]


class CleanerTests(unittest.TestCase):
    def test_parse_and_deduplicate(self):
        self.assertEqual(cleaner.parse_names('foo.exe\nFOO.EXE\nbar.exe\n'), ['foo.exe', 'bar.exe'])

    def test_parse_names_with_spaces_and_paths(self):
        self.assertEqual(cleaner.parse_names('My App.exe\n'), ['My App.exe'])
        self.assertEqual(
            cleaner.parse_names(r'"C:\My Apps\foo.exe"' + '\n' + r'c:\my apps\FOO.exe' + '\nbar.exe'),
            [r'C:\My Apps\foo.exe', 'bar.exe'])

    def test_reject_unsafe_and_protected(self):
        for name in ['svchost.exe', 'EXPLORER.EXE', '../foo.exe', '*.exe', 'foo', 'pythonw.exe',
                     r'C:\Windows\System32\svchost.exe', r'Apps\foo.exe', r'C:\Apps\*.exe', '.exe']:
            with self.subTest(name=name), self.assertRaises(ValueError):
                cleaner.parse_names(name)

    @patch('cleaner.sys.frozen', True, create=True)
    @patch('cleaner.sys.executable', r'C:\Apps\QuietStart.exe')
    def test_frozen_worker_uses_executable_without_script(self):
        self.assertEqual(cleaner.worker_args(), [r'C:\Apps\QuietStart.exe', '--background'])
        self.assertEqual(cleaner.gui_args(), [r'C:\Apps\QuietStart.exe'])
        self.assertFalse(cleaner.valid_name('quietstart.exe'))

    def test_only_selected_running_names_are_closed(self):
        with patch('cleaner.process_snapshot', return_value=FAKE_SNAPSHOT), \
             patch('cleaner.wait_until_stopped', return_value=set()), \
             patch('cleaner.record_event'), \
             patch('cleaner.log_event'), \
             patch('cleaner.run_hidden', return_value=ok_run()) as run, \
             patch.object(cleaner.time, 'sleep'):
            self.assertEqual(cleaner.clean(['FOO.exe', 'missing.exe', 'svchost.exe']),
                             [('FOO.exe', True, 'OK')])
        self.assertEqual(run.call_args_list[0].args[0], ['taskkill', '/IM', 'FOO.exe'])

    def test_dry_run_closes_nothing(self):
        with patch('cleaner.process_snapshot', return_value=FAKE_SNAPSHOT), \
             patch('cleaner.run_hidden') as run:
            results = cleaner.clean(['foo.exe'], dry_run=True)
        self.assertEqual([r[0] for r in results], ['foo.exe'])
        self.assertIn('dry-run', results[0][2])
        run.assert_not_called()

    def test_path_rule_kills_only_exact_copy_by_pid(self):
        snapshot = [
            {'name': 'foo.exe', 'pid': 42, 'path': r'C:\A\foo.exe'},
            {'name': 'foo.exe', 'pid': 43, 'path': r'C:\B\foo.exe'},
        ]
        with patch('cleaner.process_snapshot', return_value=snapshot), \
             patch('cleaner.wait_until_pids_gone', return_value=set()), \
             patch('cleaner.record_event'), patch('cleaner.log_event'), \
             patch('cleaner.run_hidden', return_value=ok_run()) as run, \
             patch.object(cleaner.time, 'sleep'):
            results = cleaner.clean([r'C:\A\foo.exe'])
        self.assertTrue(results[0][1])
        self.assertEqual(run.call_count, 1)
        self.assertEqual(run.call_args_list[0].args[0], ['taskkill', '/PID', '42'])

    def test_force_fallback_when_soft_close_survives(self):
        with patch('cleaner.process_snapshot', return_value=FAKE_SNAPSHOT), \
             patch('cleaner.wait_until_stopped', side_effect=[{'foo.exe'}, set()]), \
             patch('cleaner.record_event'), patch('cleaner.log_event'), \
             patch('cleaner.run_hidden', side_effect=[ok_run(), ok_run()]) as run, \
             patch.object(cleaner.time, 'sleep'):
            results = cleaner.clean(['foo.exe'], force=True)
        self.assertTrue(results[0][1])
        self.assertEqual(run.call_args_list[1].args[0], ['taskkill', '/IM', 'foo.exe', '/F'])

    def test_survivor_without_force_is_reported_failed(self):
        with patch('cleaner.process_snapshot', return_value=FAKE_SNAPSHOT), \
             patch('cleaner.wait_until_stopped', return_value={'foo.exe'}), \
             patch('cleaner.record_event'), patch('cleaner.log_event'), \
             patch('cleaner.run_hidden', return_value=ok_run()) as run, \
             patch.object(cleaner.time, 'sleep'):
            results = cleaner.clean(['foo.exe'])
        self.assertFalse(results[0][1])
        self.assertIn('всё ещё работает', results[0][2])
        self.assertEqual(run.call_count, 1)

    def test_find_targets_path_matching(self):
        snapshot = [
            {'name': 'foo.exe', 'pid': 42, 'path': r'C:\A\foo.exe'},
            {'name': 'foo.exe', 'pid': 43, 'path': r'C:\B\foo.exe'},
        ]
        self.assertEqual(cleaner.find_targets([r'C:\B\foo.exe', r'C:\C\foo.exe'], snapshot=snapshot),
                         [r'C:\B\foo.exe'])
        self.assertEqual(cleaner.find_targets(['foo.exe'], snapshot=snapshot), ['foo.exe'])

    def test_targets_for_rules_name_fallback_without_paths(self):
        self.assertEqual(cleaner.targets_for_rules([r'C:\A\foo.exe'], {'foo.exe'}, {}),
                         [r'C:\A\foo.exe'])


class NewFeaturesTests(unittest.TestCase):
    def test_startup_scan_is_limited_to_known_executable_at_start(self):
        commands = [r'"C:\Program Files\Steam\Steam.exe" -silent',
                    r'C:\Apps\Discord.exe --startup',
                    r'"C:\Windows\System32\cmd.exe" /c steam.exe',
                    r'"C:\Apps\MsMpEng.exe"', r'"C:\Apps\Unknown.exe"',
                    r'"C:\Apps\Steam.exe" -silent']
        self.assertEqual(cleaner.startup_candidates_from_commands(commands), ['discord.exe', 'steam.exe'])

    def test_startup_entries_dedupe_by_name_and_keep_source(self):
        entries = cleaner.startup_entries_from_items([
            (r'"C:\Program Files\Steam\Steam.exe" -silent', 'Run HKCU (64-разр.)'),
            (r'C:\Apps\Steam.exe', 'папка Startup'),
        ])
        self.assertEqual(len(entries), 1)
        self.assertEqual(entries[0]['name'], 'steam.exe')
        self.assertIn('HKCU', entries[0]['source'])

    def test_startup_folder_items_only_direct_exe(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            (folder / 'Steam.exe').touch()
            (folder / 'Discord.lnk').touch()
            (folder / 'notes.txt').touch()
            items = cleaner.startup_folder_items([folder])
        self.assertEqual(len(items), 1)
        self.assertIn('Steam.exe', items[0][0])

    def test_startup_is_opt_in_and_old_settings_are_compatible(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'config.json'
            path.write_text('{"processes": [], "interval": 60, "enabled": true}', encoding='utf-8')
            with patch('cleaner.config_path', return_value=path):
                config = cleaner.load_config()
            self.assertFalse(config['startup_cleanup'])
            self.assertEqual(config['startup_processes'], [])
            self.assertTrue(config['enabled'])
            self.assertEqual(cleaner.LAST_CONFIG_ERRORS, [])

    def test_invalid_startup_candidate_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'config.json'
            path.write_text('{"startup_cleanup": true, "startup_processes": ["msmpeng.exe"]}', encoding='utf-8')
            with patch('cleaner.config_path', return_value=path):
                config = cleaner.load_config()
            self.assertFalse(config['startup_cleanup'])
            self.assertEqual(config['startup_processes'], [])

    def test_partially_invalid_config_keeps_valid_fields(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'config.json'
            path.write_text(json.dumps({
                'processes': ['foo.exe', 'svchost.exe', 42, r'C:\Apps\Bar.exe'],
                'disabled_processes': ['baz.exe', 'foo.exe'],
                'interval': '30', 'enabled': 'yes', 'force_close': True,
            }), encoding='utf-8')
            with patch('cleaner.config_path', return_value=path):
                config = cleaner.load_config()
            self.assertEqual(config['processes'], ['foo.exe', r'C:\Apps\Bar.exe'])
            self.assertEqual(config['disabled_processes'], ['baz.exe'])  # overlap dropped
            self.assertEqual(config['interval'], 30)
            self.assertFalse(config['enabled'])  # invalid bool -> default, not the whole file
            self.assertTrue(config['force_close'])
            self.assertTrue(cleaner.LAST_CONFIG_ERRORS)
            self.assertTrue((Path(tmp) / 'config.json.bak').exists())

    def test_corrupt_config_is_backed_up_not_silently_lost(self):
        cleaner._BROKEN_CONFIG_SIGNATURE = None
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'config.json'
            path.write_bytes(b'{broken json')
            with patch('cleaner.config_path', return_value=path):
                config = cleaner.load_config()
            self.assertEqual(config, cleaner.default_config())
            self.assertEqual((Path(tmp) / 'config.json.bak').read_bytes(), b'{broken json')
            self.assertTrue(cleaner.LAST_CONFIG_ERRORS)

    @patch('cleaner.record_event')
    @patch('cleaner.log_event')
    @patch('cleaner.available_memory', side_effect=[100000000, 105242880])
    @patch('cleaner.wait_until_stopped', return_value=set())
    @patch('cleaner.process_snapshot', return_value=FAKE_SNAPSHOT)
    @patch('cleaner.run_hidden')
    def test_memory_change_and_log(self, run, snap, wait, memory, log, record):
        run.return_value = ok_run()
        with patch.object(cleaner.time, 'sleep'):
            cleaner.clean(['steam.exe'])
        self.assertEqual(cleaner.LAST_MEMORY_CHANGE, 5242880)
        self.assertIn('+5.0', cleaner.memory_text(cleaner.LAST_MEMORY_CHANGE))
        self.assertEqual(log.call_count, 2)

    def test_startup_command_marks_actual_logon(self):
        self.assertIn('--startup', cleaner.startup_command())
        self.assertNotIn('--startup', cleaner.worker_args())

    def test_startup_retry_delays_increase(self):
        delays = cleaner.STARTUP_PASS_DELAYS
        self.assertEqual(delays[0], 0)
        self.assertEqual(list(delays), sorted(delays))
        self.assertLess(sum(delays), 120)
        cfg = {'startup_processes': ['steam.exe', 'discord.exe']}
        self.assertEqual(cleaner.startup_targets(cfg, {'Steam.exe'}), ['steam.exe'])

    def test_classify_startup_command(self):
        expected = {'new-cmd'}
        self.assertEqual(cleaner.classify_startup_command(None, expected), 'missing')
        self.assertEqual(cleaner.classify_startup_command('new-cmd', expected), 'ok')
        self.assertEqual(
            cleaner.classify_startup_command(r'"C:\Old\QuietStart.exe" --startup', expected,
                                             path_exists=lambda p: True), 'outdated')
        self.assertEqual(
            cleaner.classify_startup_command(r'"C:\Old\QuietStart.exe" --startup', expected,
                                             path_exists=lambda p: False), 'stale')

    def test_snooze_lifecycle(self):
        now = cleaner.now_local()
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'config.json'
            with patch('cleaner.config_path', return_value=path), \
                 patch('cleaner.log_event'), patch('cleaner.record_event'):
                cleaner.set_snooze(1, now=now)
                cfg = cleaner.load_config()
                self.assertTrue(cleaner.snooze_active(cfg, now=now))
                self.assertFalse(cleaner.snooze_active(cfg, now=now + timedelta(hours=2)))
                # Re-saving the settings while paused keeps the original expiry.
                kept = cleaner.snooze_value_for_save(True, cfg, now=now + timedelta(minutes=10))
                self.assertEqual(kept, cfg['snooze_until'])
                self.assertFalse(cleaner.toggle_snooze(now=now))
                self.assertIsNone(cleaner.load_config()['snooze_until'])

    def test_validate_config_expired_and_broken_snooze(self):
        now = cleaner.now_local()
        past = (now - timedelta(hours=1)).isoformat()
        cfg, errors = cleaner.validate_config_data({'snooze_until': past})
        self.assertIsNone(cfg['snooze_until'])
        cfg, errors = cleaner.validate_config_data({'snooze_until': 'not-a-date'})
        self.assertIsNone(cfg['snooze_until'])
        self.assertTrue(errors)

    def test_process_rows_round_trip(self):
        rows = cleaner.rows_from_config({'processes': ['a.exe'], 'disabled_processes': [r'C:\Apps\b.exe']})
        self.assertEqual(cleaner.rows_to_config(rows), (['a.exe'], [r'C:\Apps\b.exe']))
        self.assertFalse(cleaner.add_process_row(rows, 'A.EXE'))  # already present -> enabled
        self.assertTrue(rows[0]['enabled'])
        self.assertTrue(cleaner.add_process_row(rows, 'c.exe'))
        self.assertEqual(cleaner.rows_to_config(rows)[0], ['a.exe', 'c.exe'])

    def test_worker_status_text_states(self):
        now = cleaner.now_local()
        self.assertIn('ещё не запускалась', cleaner.worker_status_text({}, now=now))
        fresh = {'running': True, 'state': 'running', 'last_check': now.isoformat(),
                 'next_check_at': (now + timedelta(seconds=60)).isoformat(),
                 'last_closed': ['steam.exe']}
        self.assertIn('работает', cleaner.worker_status_text(fresh, now=now))
        stale = dict(fresh, next_check_at=(now - timedelta(hours=2)).isoformat())
        self.assertIn('зависла', cleaner.worker_status_text(stale, now=now))
        paused = {'running': True, 'state': 'paused', 'paused_until': (now + timedelta(minutes=5)).isoformat()}
        self.assertIn('паузе', cleaner.worker_status_text(paused, now=now))
        stopped = {'running': False, 'last_check': now.isoformat()}
        self.assertIn('остановлена', cleaner.worker_status_text(stopped, now=now))

    def test_worker_status_round_trip(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'config.json'
            with patch('cleaner.config_path', return_value=path):
                cleaner.update_worker_status(running=True, state='running')
                status = cleaner.read_worker_status()
            self.assertTrue(status['running'])
            self.assertIn('updated_at', status)

    def test_history_record_read_and_stats(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'config.json'
            with patch('cleaner.config_path', return_value=path):
                cleaner.record_event('process_closed', process='steam.exe', success=True)
                cleaner.record_event('clean_summary', count=1, memory_change_mb=5.0)
                events = cleaner.read_events()
            self.assertEqual(len(events), 2)
            stats = cleaner.history_stats(events)
            self.assertEqual(stats['closed'], 1)
            self.assertIn('steam.exe', cleaner.format_event(events[0]))
            self.assertIn('+5.0', cleaner.format_event(events[1]))

    def test_running_processes_tasklist_fallback(self):
        csv_out = '"foo.exe","42","Console"\n"My App.exe","43","Console"\n'
        with patch('cleaner.process_snapshot', return_value=None), \
             patch('cleaner.run_hidden', return_value=SimpleNamespace(
                 returncode=0, stdout=csv_out, stderr='')):
            self.assertEqual(cleaner.running_processes(), ['foo.exe', 'My App.exe'])

    def test_tray_availability_is_a_bool_probe(self):
        self.assertIsInstance(cleaner.tray_available(), bool)


if __name__ == '__main__':
    unittest.main()
