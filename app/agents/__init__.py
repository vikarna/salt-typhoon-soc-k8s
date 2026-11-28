from app.agents.base import BaseSaltTyphoonAgent
from app.agents.st_ttp_1_cli_intent import CLIIntentAgent
from app.agents.st_ttp_2_defense_evasion import DefenseEvasionAgent
from app.agents.st_ttp_3_config_diff import ConfigDiffAgent
from app.agents.st_ttp_4_lateral_movement import LateralMovementAgent
from app.agents.st_ttp_5_telemetry_integrity import TelemetryIntegrityAgent
from app.agents.st_ttp_6_iam_integrity import IAMIntegrityAgent
from app.agents.st_ttp_7_protocol_integrity import ProtocolIntegrityAgent

ALL_AGENTS = [
    CLIIntentAgent,
    DefenseEvasionAgent,
    ConfigDiffAgent,
    LateralMovementAgent,
    TelemetryIntegrityAgent,
    IAMIntegrityAgent,
    ProtocolIntegrityAgent,
]

__all__ = [
    "BaseSaltTyphoonAgent",
    "CLIIntentAgent",
    "DefenseEvasionAgent",
    "ConfigDiffAgent",
    "LateralMovementAgent",
    "TelemetryIntegrityAgent",
    "IAMIntegrityAgent",
    "ProtocolIntegrityAgent",
    "ALL_AGENTS",
]
