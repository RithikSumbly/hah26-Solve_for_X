"""Target registry: which real pySigma backend and processing pipeline produce each export target."""
from importlib.metadata import version

from sigma.backends.elasticsearch import EqlBackend, ESQLBackend, LuceneBackend
from sigma.backends.kusto import KustoBackend
from sigma.backends.splunk import SplunkBackend
from sigma.collection import SigmaCollection
from sigma.pipelines.elasticsearch.windows import ecs_windows
from sigma.pipelines.microsoftxdr import microsoft_xdr_pipeline
from sigma.pipelines.sentinelasim import sentinel_asim_pipeline
from sigma.pipelines.splunk import splunk_windows_pipeline
from sigma.pipelines.sysmon import sysmon_pipeline

# name -> (language, backend class, pipeline factory, package, status upstream, description)
TARGETS = {
    "splunk_spl": dict(language="SPL", backend=SplunkBackend, fmt="default",
                       pipeline=lambda: sysmon_pipeline() + splunk_windows_pipeline(),
                       packages=["pysigma-backend-splunk", "pysigma-pipeline-sysmon"],
                       note="Splunk SPL; sysmon_pipeline (adds Sysmon source and EventCode) then splunk_windows_pipeline."),
    "kql_xdr": dict(language="KQL", backend=KustoBackend, fmt="default", pipeline=microsoft_xdr_pipeline,
                    packages=["pysigma-backend-kusto"],
                    note="Microsoft Defender XDR advanced hunting, table DeviceProcessEvents (upstream: production-ready)."),
    "kql_sentinel_asim": dict(language="KQL", backend=KustoBackend, fmt="default", pipeline=sentinel_asim_pipeline,
                              packages=["pysigma-backend-kusto"],
                              note="Microsoft Sentinel ASIM imProcessCreate (upstream: Beta)."),
    "es_lucene": dict(language="Lucene", backend=LuceneBackend, fmt="default", pipeline=ecs_windows,
                      packages=["pysigma-backend-elasticsearch"], note="Elasticsearch Lucene query string, ECS fields (ecs_windows)."),
    "es_esql": dict(language="ES|QL", backend=ESQLBackend, fmt="default", pipeline=ecs_windows,
                    packages=["pysigma-backend-elasticsearch"], note="Elasticsearch ES|QL, ECS fields (ecs_windows)."),
    "es_eql": dict(language="EQL", backend=EqlBackend, fmt="default", pipeline=ecs_windows,
                   packages=["pysigma-backend-elasticsearch"], note="Elasticsearch EQL, ECS fields (ecs_windows)."),
}


def versions():
    pk = ["pysigma", "pysigma-backend-splunk", "pysigma-backend-kusto", "pysigma-backend-elasticsearch",
          "pysigma-pipeline-sysmon", "pysigma-pipeline-windows"]
    return {p: version(p) for p in pk}


def convert(rule_dict, target):
    """Convert one rule dict. Returns (query_or_None, error_or_None). Fresh backend and pipeline every call."""
    t = TARGETS[target]
    try:
        coll = SigmaCollection.from_dicts([rule_dict])
        b = t["backend"](processing_pipeline=t["pipeline"]())
        out = b.convert(coll, output_format=t["fmt"])
        if len(out) != 1:
            return None, f"expected 1 query, got {len(out)}"
        q = out[0]
        if not isinstance(q, str):
            q = str(q)
        return q, None
    except Exception as ex:  # noqa: BLE001 every refusal is reported, never dropped
        return None, f"{type(ex).__name__}: {str(ex)[:400]}"
