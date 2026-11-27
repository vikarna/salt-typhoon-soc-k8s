import os
import yaml
from typing import Dict, Any


def load_config(path: str = None) -> Dict[str, Any]:
    cfg_path = path or os.getenv("CONFIG_PATH", "config.yaml")
    with open(cfg_path, "r", encoding="utf-8") as f:
        cfg = yaml.safe_load(f)

    if os.getenv("SPLUNK_MCP_URL"):
        cfg["splunk"]["mcp_url"] = os.getenv("SPLUNK_MCP_URL")
    if os.getenv("SPLUNK_DEFAULT_EARLIEST"):
        cfg["splunk"]["default_earliest"] = os.getenv("SPLUNK_DEFAULT_EARLIEST")
    if os.getenv("LLM_BASE_URL"):
        cfg["llm"]["base_url"] = os.getenv("LLM_BASE_URL")
    if os.getenv("LLM_MODEL"):
        cfg["llm"]["model_name"] = os.getenv("LLM_MODEL")
    if os.getenv("ENVIRONMENT_NAME"):
        cfg["environment"]["name"] = os.getenv("ENVIRONMENT_NAME")
    return cfg
