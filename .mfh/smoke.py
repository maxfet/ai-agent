"""Isolated image smoke: no scheduler, mounts, network or real credentials."""
from swarm_agent.incident_adapter import IncidentAdapterConfig
from swarm_agent.alertmanager_client import create_silence
assert IncidentAdapterConfig.__dataclass_fields__['plan_notifications'].default is False
assert create_silence('synthetic', 'synthetic') == []
print('PASS: G5 silence guard and outbox default; no scheduler started')
