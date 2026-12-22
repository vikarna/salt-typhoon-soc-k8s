from app.agents.base import BaseSaltTyphoonAgent
from app.agents.st_ttp_1_cli_intent import CLIIntentAgent
from app.agents.st_ttp_2_defense_evasion import DefenseEvasionAgent
from app.agents.st_ttp_3_config_diff import ConfigDiffAgent
from app.agents.st_ttp_4_lateral_movement import LateralMovementAgent
from app.agents.st_ttp_5_telemetry_integrity import TelemetryIntegrityAgent
from app.agents.st_ttp_6_iam_integrity import IAMIntegrityAgent
from app.agents.st_ttp_7_protocol_integrity import ProtocolIntegrityAgent
from app.agents.uc_08_config_extraction import ConfigExtractionAgent
from app.agents.uc_10_unauthorized_mgmt import UnauthorizedMgmtAccessAgent
from app.agents.uc_11_aci_acl_weakening import ACIAclWeakeningAgent
from app.agents.uc_12_apic_unauthorized_api import APICUnauthorizedAPIAgent
from app.agents.uc_13_nxos_guestshell import NXOSGuestShellAgent
from app.agents.uc_18_ftd_c2_indicators import FTDC2IndicatorsAgent
from app.agents.uc_19_vpn_credential_abuse import VPNCredentialAbuseAgent
from app.agents.uc_20_ftd_resource_exhaustion import FTDResourceExhaustionAgent
from app.agents.uc_26_password_spraying import PasswordSprayingAgent
from app.agents.aegis_talos_misp import AegisTalosMISPAgent
from app.agents.uc_27_external_perimeter_hunter import ExternalPerimeterHunterAgent
from app.agents.uc_28_multi_device_anomaly_hunter import MultiDeviceAnomalyHunterAgent
from app.agents.uc_29_cross_device_killchain_hunter import CrossDeviceKillChainHunterAgent

ALL_AGENTS = [
    CLIIntentAgent,
    DefenseEvasionAgent,
    ConfigDiffAgent,
    LateralMovementAgent,
    TelemetryIntegrityAgent,
    IAMIntegrityAgent,
    ProtocolIntegrityAgent,
    ConfigExtractionAgent,
    UnauthorizedMgmtAccessAgent,
    ACIAclWeakeningAgent,
    APICUnauthorizedAPIAgent,
    NXOSGuestShellAgent,
    FTDC2IndicatorsAgent,
    VPNCredentialAbuseAgent,
    FTDResourceExhaustionAgent,
    PasswordSprayingAgent,
    AegisTalosMISPAgent,
    ExternalPerimeterHunterAgent,
    MultiDeviceAnomalyHunterAgent,
    CrossDeviceKillChainHunterAgent,
]

__all__ = [cls.__name__ for cls in ALL_AGENTS] + ["BaseSaltTyphoonAgent", "ALL_AGENTS"]
