"""Shared test setup: a known operator token, so tests never create or read data/api_token."""
import os

TEST_TOKEN = "test-operator-token-0123456789abcdef"
os.environ["LURKHOUND_API_TOKEN"] = TEST_TOKEN
AUTH = {"Authorization": f"Bearer {TEST_TOKEN}"}
