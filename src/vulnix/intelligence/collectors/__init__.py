"""Collectors for the vulnerability intelligence sources (see docs/INTELLIGENCE_INTEGRATIONS.md).

Each module has pure parser functions (payload -> records) and one async class that only does I/O
through IntelHttpClient.
"""

from vulnix.intelligence.collectors.cveorg import CveOrgCollector
from vulnix.intelligence.collectors.epss import EpssCollector
from vulnix.intelligence.collectors.exploitdb import ExploitDbCollector
from vulnix.intelligence.collectors.ghsa import GhsaCollector
from vulnix.intelligence.collectors.kev import KevCollector
from vulnix.intelligence.collectors.nvd import NvdCollector
from vulnix.intelligence.collectors.osv import OsvCollector

__all__ = ["CveOrgCollector", "EpssCollector", "ExploitDbCollector", "GhsaCollector", "KevCollector", "NvdCollector", "OsvCollector"]
