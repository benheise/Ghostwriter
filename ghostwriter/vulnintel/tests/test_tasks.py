"""Tests for the jobs that refresh the KEV catalog and EPSS scores."""

# Standard Libraries
from datetime import date, datetime, time, timedelta, timezone
from unittest import mock

# Django Imports
from django.test import TestCase
from django.utils import timezone as django_timezone

# 3rd Party Libraries
from django_q.models import Schedule

# Ghostwriter Libraries
from ghostwriter.factories import FindingFactory, ReportFindingLinkFactory
from ghostwriter.vulnintel import feeds
from ghostwriter.vulnintel.feeds import FeedError
from ghostwriter.vulnintel.models import EpssScore, KnownExploitedVulnerability, VulnIntelConfiguration
from ghostwriter.vulnintel.tasks import (
    REFRESH_TASK,
    apply_epss,
    lookup_epss_scores,
    referenced_cves,
    refresh_epss,
    refresh_kev,
    refresh_vulnerability_intel,
)
from ghostwriter.vulnintel.tests.fixtures import epss_api_document, epss_document, kev_document, kev_entry

DOWNLOAD = "ghostwriter.vulnintel.tasks.download"


def configure(**fields):
    config = VulnIntelConfiguration.get_solo()
    for name, value in fields.items():
        setattr(config, name, value)
    config.save()
    return config


@mock.patch.object(feeds, "MIN_KEV_ENTRIES", 2)
class RefreshKevTests(TestCase):
    def test_stores_catalog_and_status(self):
        config = configure(enable_kev=True)
        summary = refresh_kev(
            config,
            kev_document([kev_entry("CVE-2021-44228", knownRansomwareCampaignUse="Known"), kev_entry("CVE-2014-0160")]),
        )
        self.assertIn("2 entries, 2 new, 0 removed", summary)
        log4shell = KnownExploitedVulnerability.objects.get(cve_id="CVE-2021-44228")
        self.assertTrue(log4shell.known_ransomware)
        self.assertEqual(log4shell.due_date, date(2026, 11, 22))
        config.refresh_from_db()
        self.assertEqual(config.kev_catalog_version, "2026.11.20")
        self.assertEqual(config.kev_count, 2)
        self.assertIsNotNone(config.kev_synced_at)

    def test_updates_entries_and_marks_removed_ones(self):
        config = configure(enable_kev=True)
        refresh_kev(config, kev_document([kev_entry("CVE-2021-44228"), kev_entry("CVE-2014-0160")]))
        summary = refresh_kev(
            config,
            kev_document(
                [kev_entry("CVE-2021-44228", dueDate="2026-12-01"), kev_entry("CVE-2023-4966")],
                version="2026.11.21",
                released="2026-11-21T10:00:00Z",
            ),
        )
        self.assertIn("2 entries, 1 new, 1 removed", summary)
        self.assertEqual(KnownExploitedVulnerability.objects.get(cve_id="CVE-2021-44228").due_date, date(2026, 12, 1))
        removed = KnownExploitedVulnerability.objects.get(cve_id="CVE-2014-0160")
        self.assertIsNotNone(removed.removed_on)

        # An entry CISA restores loses its removal date
        refresh_kev(
            config,
            kev_document(
                [kev_entry("CVE-2021-44228"), kev_entry("CVE-2014-0160")],
                version="2026.11.22",
                released="2026-11-22T10:00:00Z",
            ),
        )
        removed.refresh_from_db()
        self.assertIsNone(removed.removed_on)

    def test_refuses_older_catalog(self):
        config = configure(enable_kev=True)
        refresh_kev(config, kev_document([kev_entry("CVE-2021-44228"), kev_entry("CVE-2014-0160")]))
        with self.assertRaisesMessage(FeedError, "older than the stored copy"):
            refresh_kev(
                config,
                kev_document([kev_entry("CVE-2023-4966"), kev_entry("CVE-2014-0160")], released="2026-01-01T00:00:00Z"),
            )
        self.assertFalse(KnownExploitedVulnerability.objects.filter(cve_id="CVE-2023-4966").exists())

    def test_refuses_a_catalog_dated_in_the_future(self):
        config = configure(enable_kev=True)
        future = (django_timezone.now() + timedelta(days=3)).strftime("%Y-%m-%dT%H:%M:%SZ")
        with self.assertRaisesMessage(FeedError, "dated in the future"):
            refresh_kev(
                config, kev_document([kev_entry("CVE-2021-44228"), kev_entry("CVE-2014-0160")], released=future)
            )
        self.assertFalse(KnownExploitedVulnerability.objects.exists())
        config.refresh_from_db()
        self.assertIsNone(config.kev_released_at)

    def test_a_stored_future_date_does_not_block_later_catalogs(self):
        # A date stored before future dates were refused, or set by hand
        config = configure(enable_kev=True)
        VulnIntelConfiguration.objects.update(kev_released_at=django_timezone.now() + timedelta(days=3650))
        config.refresh_from_db()
        refresh_kev(config, kev_document([kev_entry("CVE-2021-44228"), kev_entry("CVE-2014-0160")]))
        config.refresh_from_db()
        self.assertEqual(config.kev_released_at.date(), date(2026, 11, 20))
        self.assertEqual(KnownExploitedVulnerability.objects.count(), 2)

    def test_bad_download_keeps_stored_data(self):
        config = configure(enable_kev=True)
        refresh_kev(config, kev_document([kev_entry("CVE-2021-44228"), kev_entry("CVE-2014-0160")]))
        with self.assertRaises(FeedError):
            refresh_kev(config, kev_document([kev_entry("CVE-2023-4966")]))
        self.assertEqual(KnownExploitedVulnerability.objects.filter(removed_on__isnull=True).count(), 2)

    @mock.patch(DOWNLOAD)
    def test_downloads_from_configured_feed(self, download):
        download.return_value = kev_document([kev_entry("CVE-2021-44228"), kev_entry("CVE-2014-0160")])
        config = configure(enable_kev=True, kev_feed_url="https://mirror.example.com/kev.json", request_timeout=30)
        refresh_kev(config)
        download.assert_called_once_with("https://mirror.example.com/kev.json", 30, config.max_download_bytes)


@mock.patch.object(feeds, "MIN_EPSS_ROWS", 3)
class RefreshEpssTests(TestCase):
    rows = [
        ("CVE-1999-0001", "0.04753", "0.92097"),
        ("CVE-2014-0160", "0.99999", "0.99997"),
        ("CVE-2021-44228", "0.99999", "1.00000"),
    ]

    def setUp(self):
        FindingFactory(cves=["CVE-2021-44228", "CVE-2099-0001"])
        ReportFindingLinkFactory(cves=["CVE-2014-0160"])

    def test_referenced_cves(self):
        self.assertEqual(referenced_cves(), {"CVE-2021-44228", "CVE-2099-0001", "CVE-2014-0160"})

    def test_stores_scores_for_referenced_cves_only(self):
        config = configure(enable_epss=True)
        summary = refresh_epss(config, epss_document(self.rows))
        self.assertIn("2 scores stored, 1 CVE IDs not in the file", summary)
        self.assertEqual(set(EpssScore.objects.values_list("cve_id", flat=True)), {"CVE-2021-44228", "CVE-2014-0160"})
        score = EpssScore.objects.get(cve_id="CVE-2021-44228")
        self.assertEqual(score.epss, 0.99999)
        self.assertEqual(score.score_date, date(2026, 11, 22))
        self.assertEqual(score.model_version, "v2026.06.15")
        config.refresh_from_db()
        self.assertEqual(config.epss_score_date, date(2026, 11, 22))
        self.assertEqual(config.epss_count, 2)

    def test_drops_scores_no_finding_references(self):
        config = configure(enable_epss=True)
        EpssScore.objects.create(cve_id="CVE-2010-0001", epss="0.1", percentile="0.5", score_date=date(2026, 11, 1))
        summary = refresh_epss(config, epss_document(self.rows))
        self.assertIn("1 no longer referenced", summary)
        self.assertFalse(EpssScore.objects.filter(cve_id="CVE-2010-0001").exists())

    def test_refuses_older_scores(self):
        config = configure(enable_epss=True)
        refresh_epss(config, epss_document(self.rows, score_date="2026-11-22"))
        with self.assertRaisesMessage(FeedError, "older than the stored ones"):
            refresh_epss(config, epss_document([(c, "0.1", "0.1") for c, _, _ in self.rows], score_date="2026-11-01"))
        self.assertEqual(EpssScore.objects.get(cve_id="CVE-2021-44228").epss, 0.99999)

    def test_refuses_scores_dated_in_the_future(self):
        config = configure(enable_epss=True)
        future = (django_timezone.now().date() + timedelta(days=3)).isoformat()
        with self.assertRaisesMessage(FeedError, "dated in the future"):
            refresh_epss(config, epss_document(self.rows, score_date=future))
        self.assertFalse(EpssScore.objects.exists())

    def test_a_stored_future_date_does_not_block_later_scores(self):
        config = configure(enable_epss=True)
        VulnIntelConfiguration.objects.update(epss_score_date=django_timezone.now().date() + timedelta(days=3650))
        config.refresh_from_db()
        refresh_epss(config, epss_document(self.rows))
        config.refresh_from_db()
        self.assertEqual(config.epss_score_date, date(2026, 11, 22))

    def test_keeps_a_score_looked_up_while_the_file_was_downloading(self):
        # The finding gained a CVE ID, and a lookup stored its score, after the refresh had
        # already listed the CVE IDs to keep
        config = configure(enable_epss=True)
        wanted = referenced_cves()
        FindingFactory(cves=["CVE-2023-4966"])
        EpssScore.objects.create(cve_id="CVE-2023-4966", epss="0.7", percentile="0.9", score_date=date(2026, 11, 22))
        apply_epss(feeds.parse_epss(epss_document(self.rows), wanted=wanted), config, wanted)
        self.assertTrue(EpssScore.objects.filter(cve_id="CVE-2023-4966").exists())

    @mock.patch(DOWNLOAD)
    def test_skips_download_when_no_cves_are_referenced(self, download):
        from ghostwriter.reporting.models import Finding, ReportFindingLink

        Finding.objects.update(cves=[])
        ReportFindingLink.objects.update(cves=[])
        config = configure(enable_epss=True)
        self.assertIn("nothing was downloaded", refresh_epss(config))
        download.assert_not_called()


@mock.patch.object(feeds, "MIN_KEV_ENTRIES", 2)
@mock.patch.object(feeds, "MIN_EPSS_ROWS", 1)
class RefreshVulnerabilityIntelTests(TestCase):
    def setUp(self):
        FindingFactory(cves=["CVE-2021-44228"])

    @mock.patch(DOWNLOAD)
    def test_does_nothing_when_disabled(self, download):
        configure(enable_kev=False, enable_epss=False)
        self.assertIn("both disabled", refresh_vulnerability_intel())
        download.assert_not_called()

    @mock.patch(DOWNLOAD)
    def test_refreshes_enabled_sources(self, download):
        kev = kev_document([kev_entry("CVE-2021-44228"), kev_entry("CVE-2014-0160")])
        epss = epss_document([("CVE-2021-44228", "0.9", "0.99")])
        download.side_effect = lambda url, *args: kev if "known_exploited" in url else epss
        configure(enable_kev=True, enable_epss=True)
        summary = refresh_vulnerability_intel()
        self.assertIn("KEV 2026.11.20", summary)
        self.assertIn("EPSS 2026-11-22", summary)
        config = VulnIntelConfiguration.objects.get()
        self.assertEqual(config.last_error, "")
        self.assertIsNotNone(config.last_run_at)

    @mock.patch(DOWNLOAD)
    def test_one_failing_source_does_not_stop_the_other(self, download):
        epss = epss_document([("CVE-2021-44228", "0.9", "0.99")])

        def fake(url, *args):
            if "known_exploited" in url:
                raise FeedError("Could not download the KEV catalog")
            return epss

        download.side_effect = fake
        configure(enable_kev=True, enable_epss=True)
        summary = refresh_vulnerability_intel()
        self.assertIn("EPSS 2026-11-22", summary)
        self.assertIn("KEV: Could not download", summary)
        self.assertTrue(EpssScore.objects.filter(cve_id="CVE-2021-44228").exists())
        self.assertIn("KEV: Could not download", VulnIntelConfiguration.objects.get().last_error)

    @mock.patch(DOWNLOAD)
    def test_fails_the_task_when_every_source_fails(self, download):
        download.side_effect = FeedError("unreachable")
        configure(enable_kev=True, enable_epss=False)
        with self.assertRaisesMessage(RuntimeError, "KEV: unreachable"):
            refresh_vulnerability_intel()
        self.assertEqual(VulnIntelConfiguration.objects.get().last_error, "KEV: unreachable")

    @mock.patch(DOWNLOAD)
    def test_status_writes_keep_settings_saved_meanwhile(self, download):
        download.return_value = kev_document([kev_entry("CVE-2021-44228"), kev_entry("CVE-2014-0160")])
        config = configure(enable_kev=True)
        # An admin changes a setting while the refresh holds an older copy of the configuration
        VulnIntelConfiguration.objects.filter(pk=config.pk).update(request_timeout=120)
        with mock.patch.object(VulnIntelConfiguration, "get_solo", return_value=config):
            refresh_vulnerability_intel()
        self.assertEqual(VulnIntelConfiguration.objects.get().request_timeout, 120)


@mock.patch.object(feeds, "MIN_KEV_ENTRIES", 2)
class ScheduleRealignmentTests(TestCase):
    """The scheduler sets the next run to "now plus the interval"; each refresh puts it back on the Run Time."""

    def next_run_after_refresh(self, frequency, scheduler_next_run):
        configure(enable_kev=True, update_frequency=frequency, run_at=time(14, 0))
        Schedule.objects.filter(func=REFRESH_TASK).update(next_run=scheduler_next_run)
        with mock.patch(DOWNLOAD) as download:
            download.return_value = kev_document([kev_entry("CVE-2021-44228"), kev_entry("CVE-2014-0160")])
            refresh_vulnerability_intel()
        return Schedule.objects.get(func=REFRESH_TASK).next_run

    def test_daily_drift_is_removed(self):
        drifted = datetime(2026, 12, 2, 14, 0, 47, tzinfo=timezone.utc)
        self.assertEqual(
            self.next_run_after_refresh(VulnIntelConfiguration.FREQUENCY_DAILY, drifted),
            datetime(2026, 12, 2, 14, 0, tzinfo=timezone.utc),
        )

    def test_a_late_run_does_not_move_the_following_ones(self):
        # The worker was down at 14:00 and the refresh ran at 22:10, so the scheduler chose 22:10 tomorrow
        late = datetime(2026, 12, 4, 22, 10, 17, tzinfo=timezone.utc)
        self.assertEqual(
            self.next_run_after_refresh(VulnIntelConfiguration.FREQUENCY_DAILY, late),
            datetime(2026, 12, 4, 14, 0, tzinfo=timezone.utc),
        )

    def test_six_hourly_runs_stay_on_the_grid(self):
        drifted = datetime(2026, 12, 2, 8, 1, 47, tzinfo=timezone.utc)
        self.assertEqual(
            self.next_run_after_refresh(VulnIntelConfiguration.FREQUENCY_6_HOURS, drifted),
            datetime(2026, 12, 2, 8, 0, tzinfo=timezone.utc),
        )

    def test_weekly_runs_keep_their_time_of_day(self):
        drifted = datetime(2026, 12, 9, 14, 0, 47, tzinfo=timezone.utc)
        self.assertEqual(
            self.next_run_after_refresh(VulnIntelConfiguration.FREQUENCY_WEEKLY, drifted),
            datetime(2026, 12, 9, 14, 0, tzinfo=timezone.utc),
        )

    def test_a_run_on_time_is_left_alone(self):
        on_time = datetime(2026, 12, 2, 14, 0, tzinfo=timezone.utc)
        self.assertEqual(self.next_run_after_refresh(VulnIntelConfiguration.FREQUENCY_DAILY, on_time), on_time)

    def test_no_schedule_is_not_an_error(self):
        configure(enable_kev=True, update_frequency=VulnIntelConfiguration.FREQUENCY_DISABLED)
        self.assertFalse(Schedule.objects.filter(func=REFRESH_TASK).exists())
        with mock.patch(DOWNLOAD) as download:
            download.return_value = kev_document([kev_entry("CVE-2021-44228"), kev_entry("CVE-2014-0160")])
            self.assertIn("2 entries", refresh_vulnerability_intel())
        self.assertFalse(Schedule.objects.filter(func=REFRESH_TASK).exists())

    def test_a_realignment_failure_does_not_fail_the_refresh(self):
        configure(enable_kev=True)
        with mock.patch(DOWNLOAD) as download, mock.patch(
            "ghostwriter.vulnintel.schedule.realign_next_run", side_effect=RuntimeError("locked")
        ):
            download.return_value = kev_document([kev_entry("CVE-2021-44228"), kev_entry("CVE-2014-0160")])
            self.assertIn("2 entries", refresh_vulnerability_intel())


class LookupEpssScoresTests(TestCase):
    @mock.patch(DOWNLOAD)
    def test_does_nothing_when_disabled(self, download):
        configure(enable_epss=False)
        self.assertEqual(lookup_epss_scores(["CVE-2021-44228"]), "EPSS is disabled")
        download.assert_not_called()

    @mock.patch(DOWNLOAD)
    def test_looks_up_only_unscored_cves(self, download):
        configure(enable_epss=True, epss_api_url="https://api.example.com/epss")
        EpssScore.objects.create(cve_id="CVE-2014-0160", epss="0.5", percentile="0.5", score_date=date(2026, 11, 1))
        download.return_value = epss_api_document([("CVE-2021-44228", "0.99999", "1.0", "2026-11-22")])
        summary = lookup_epss_scores(["cve-2021-44228", "CVE-2014-0160", "Log4Shell"])
        self.assertEqual(summary, "EPSS lookup: 1 of 1 CVE IDs scored")
        url = download.call_args[0][0]
        self.assertTrue(url.startswith("https://api.example.com/epss?cve="))
        self.assertIn("CVE-2021-44228", url)
        self.assertNotIn("CVE-2014-0160", url)
        self.assertEqual(EpssScore.objects.get(cve_id="CVE-2014-0160").epss, 0.5)
        self.assertEqual(EpssScore.objects.get(cve_id="CVE-2021-44228").score_date, date(2026, 11, 22))

    @mock.patch(DOWNLOAD)
    def test_stores_only_the_cves_it_asked_for(self, download):
        configure(enable_epss=True)
        download.return_value = epss_api_document(
            [("CVE-2021-44228", "0.9", "0.9", "2026-11-22"), ("CVE-1999-0001", "0.5", "0.5", "2026-11-22")]
        )
        self.assertEqual(lookup_epss_scores(["CVE-2021-44228"]), "EPSS lookup: 1 of 1 CVE IDs scored")
        self.assertEqual(list(EpssScore.objects.values_list("cve_id", flat=True)), ["CVE-2021-44228"])

    @mock.patch("ghostwriter.vulnintel.tasks.EPSS_API_BATCH", 2)
    @mock.patch(DOWNLOAD)
    def test_batches_requests(self, download):
        configure(enable_epss=True)
        download.return_value = epss_api_document([])
        lookup_epss_scores([f"CVE-2020-{n:04d}" for n in range(1, 6)])
        self.assertEqual(download.call_count, 3)

    @mock.patch(DOWNLOAD)
    def test_nothing_to_do(self, download):
        configure(enable_epss=True)
        EpssScore.objects.create(cve_id="CVE-2014-0160", epss="0.5", percentile="0.5", score_date=date(2026, 11, 1))
        self.assertEqual(lookup_epss_scores(["CVE-2014-0160"]), "Every CVE ID already has a score")
        download.assert_not_called()


class StatusDatesTests(TestCase):
    @mock.patch.object(feeds, "MIN_KEV_ENTRIES", 2)
    def test_catalog_release_time_is_stored_in_utc(self):
        config = configure(enable_kev=True)
        refresh_kev(config, kev_document([kev_entry("CVE-2021-44228"), kev_entry("CVE-2014-0160")]))
        config.refresh_from_db()
        self.assertEqual(config.kev_released_at, datetime(2026, 11, 20, 17, 48, 39, 151600, tzinfo=timezone.utc))
