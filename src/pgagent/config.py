from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    # Target database connections (bluebox)
    ro_dsn: str = "postgresql://agent_ro:agent_ro_pw@localhost:5432/bluebox"
    exec_dsn: str = "postgresql://agent_exec:agent_exec_pw@localhost:5432/bluebox"

    # Store database connection (appdb)
    store_dsn: str = "postgresql://agent_store:agent_store_pw@localhost:5432/appdb"
    llm_api_key: str = ""
    openrouter_api_key: str = ""
    llm_model: str = "openrouter/free"
    openrouter_base_url: str = "https://openrouter.ai/api/v1/chat/completions"
    copilot_samples: int = 3
    copilot_confidence_threshold: float = 0.6
    copilot_timeout_s: float = 30.0
    copilot_rag_top_k: int = 5

    @field_validator("llm_model", mode="before")
    @classmethod
    def _default_blank_llm_model(cls, value: object) -> object:
        if value is None or (isinstance(value, str) and not value.strip()):
            return "openrouter/free"
        return value

    # detector thresholds
    bloat_dead_ratio: float = 0.2
    bloat_min_dead: int = 10_000
    stale_mod_ratio: float = 0.2
    stale_min_mod: int = 1_000
    idle_txn_seconds: int = 30
    kill_requires_blocking: bool = False   # True = only kill idle-in-txn sessions that block others
    lock_wait_seconds: int = 5
    repl_lag_bytes: int = 8 * 1024 * 1024
    xid_age_warn: int = 100_000_000
    xid_age_emergency: int = 200_000_000
    index_bloat_ratio: float = 0.3
    index_bloat_min_bytes: int = 1_048_576
    conn_usage_ratio: float = 0.8
    idle_conn_seconds: int = 300
    killable_idle_apps: list[str] = Field(
        default_factory=lambda: ["scenario_idle_conn", "workload_chaos", "bluebox_app"]
    )
    runaway_query_seconds: int = 60
    autovacuum_lag_multiplier: float = 2.0
    autovacuum_lag_min_dead: int = 10_000
    autovacuum_tune_scale_factor: float = 0.02
    autovacuum_tune_threshold: int = 50
    slot_retained_wal_bytes: int = 256 * 1024 * 1024
    prepared_xact_seconds: int = 300
    seq_exhaustion_ratio: float = 0.75
    deadlock_delta_threshold: int = 1
    unused_index_min_bytes: int = 10 * 1024 * 1024

    # policy
    max_actions_per_hour: int = 20
    per_action_max_per_hour: dict[str, int] = Field(
        default_factory=lambda: {
            "analyze_table": 10,
            "vacuum_table": 10,
            "reindex_concurrently": 5,
            "terminate_backend": 5,
            "vacuum_freeze": 5,
            "terminate_idle_conn": 5,
            "cancel_backend": 5,
            "tune_autovacuum": 5,
            "reset_autovacuum": 5,
        }
    )
    reindex_max_bytes: int = 1_000_000_000
    load_guard_max_conn_ratio: float = 0.8
    load_guard_max_repl_lag_bytes: int = 256 * 1024 * 1024
    cooldown_s: int = 120
    dry_run: bool = False


settings = Settings()
