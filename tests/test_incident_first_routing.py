from swarm_agent.incident_router import route_ai_finding
from swarm_agent.llm import LLMAnalysis
from swarm_agent.sift import EventCluster


def test_incident_first_defaults_to_incident_dry_run_and_blocks_direct_issue():
    cluster = EventCluster(
        origin_host="ubntraspberrypi",
        noise_class="investigate",
        event_count=3,
        log_samples=["docker stack service unavailable"],
        heuristic_priority=18.0,
        source_type="docker",
        stack_name="monitoring",
        service_name="prometheus",
    )
    analysis = LLMAnalysis(
        summary="Prometheus is failing",
        severity="critical",
        confidence=0.95,
        suggested_title="Prometheus service degraded",
        suggested_labels=["incident", "stack/monitoring"],
        action="incident",
        raw_response="{}",
        root_cause="prometheus_degraded",
        root_cause_description="Prometheus is failing to scrape or serve data.",
        impact_score=4,
        probability_score=4,
        priority=16.0,
        verdict="incident",
    )

    route = route_ai_finding(cluster, analysis)

    assert route["route"] == "incident_dry_run"
    assert "issue_allowed" not in route
    assert route["issue_number"] is None
    assert "incident" in route["incident_summary"].lower()
