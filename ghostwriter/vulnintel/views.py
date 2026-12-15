"""This contains the views used by the Vulnerability Intelligence application."""

# Django Imports
from django.http import JsonResponse

# Ghostwriter Libraries
from ghostwriter.api.views import HasuraEventView
from ghostwriter.vulnintel.signals import queue_epss_lookup


class GraphqlFindingCvesChangeEvent(HasuraEventView):
    """
    After a :model:`reporting.Finding` or :model:`reporting.ReportFindingLink` entry is inserted, or
    its CVE IDs are changed, through the GraphQL API, queue an EPSS lookup for CVE IDs that have no
    stored score yet.

    The collaborative editor saves findings through GraphQL, which never runs the models' ``save()``
    and so never sends the ``post_save`` signal that covers changes made by Django itself.
    """

    def post(self, request, *args, **kwargs):
        new = self.new_data if isinstance(self.new_data, dict) else {}
        old = self.old_data if isinstance(self.old_data, dict) else {}
        if new.get("cves") and new.get("cves") != old.get("cves"):
            queue_epss_lookup(new["cves"])
        return JsonResponse(self.data, status=self.status)
