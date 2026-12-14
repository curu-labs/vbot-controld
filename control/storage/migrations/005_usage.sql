-- Existing calls cannot be attributed reliably. Do not charge them to main.
ALTER TABLE bot_usage_calls ADD COLUMN purpose TEXT NOT NULL DEFAULT 'legacy';
ALTER TABLE user_llm_configs ADD COLUMN context_window INTEGER NOT NULL DEFAULT 0;
