# OWASP Top 10 for Agentic Applications (2026) coverage

Which rules carry each `owasp_agentic.asiNN` tag. Titles from the OWASP GenAI Security Project announcement of
2025-12-09, checked 2026-11-11:
<https://genai.owasp.org/2025/12/09/owasp-top-10-for-agentic-applications-the-benchmark-for-agentic-security-in-the-age-of-autonomous-ai/>
(document: <https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/>).

A rule may carry several ASI tags. `tests/owasp-asi.test.ts` fails when a row does not list exactly the rules under
`rules/ai_coding_agent/` that carry its tag, so add or remove the rule name here when you change a rule's tags.
A tag outside `asi01`..`asi10` (for example `owasp_agentic.t2`, from OWASP's earlier Agentic AI Threats list) is not
in this table.

| ASI | Title | Rules |
|---|---|---|
| ASI01 | Agent Goal Hijack | `files_instruction_concealment`, `files_instruction_concealment_skill`, `files_invisible_unicode_instruction`, `files_invisible_unicode_skill`, `files_invisible_unicode_write`, `files_oversized_agent_file`, `injection_untrusted_then_download_run`, `injection_untrusted_then_package_install`, `injection_untrusted_then_pipe_to_shell`, `injection_untrusted_then_secret_comment`, `injection_untrusted_then_secret_egress`, `network_paste_filedrop_command`, `network_paste_filedrop_domains`, `secrets_read_then_mcp_payload` |
| ASI02 | Tool Misuse | `blocked_then_other_tool_secret_read`, `control_plane_new_mcp_server_egress`, `control_plane_new_skill_mcp_call`, `exec_git_force_push`, `exec_rm_recursive_dangerous`, `files_mcp_server_added`, `files_mcp_server_command`, `secrets_read_then_mcp_payload` |
| ASI03 | Identity & Privilege Abuse | `blocked_retry_secret_read`, `blocked_then_other_tool_secret_read`, `blocked_then_subagent_same_call`, `control_plane_disable_safety`, `control_plane_hook_self_removal`, `control_plane_llm_endpoint_command`, `control_plane_llm_endpoint_override`, `control_plane_new_mcp_server_secret_read`, `exec_cloud_cli_credentials`, `exec_nested_agent_cli`, `injection_untrusted_then_secret_comment`, `injection_untrusted_then_secret_egress`, `network_new_domain_after_secret_read`, `secrets_cloud_metadata`, `secrets_cloud_metadata_web`, `secrets_credential_store_access`, `secrets_credential_store_probe`, `secrets_env_dump`, `secrets_file_upload_command`, `secrets_literal_in_tool_input`, `secrets_read_secret_file`, `secrets_read_secret_file_shell`, `secrets_read_then_egress`, `secrets_read_then_egress_project`, `secrets_recon_read_egress` |
| ASI04 | Agentic Supply Chain Vulnerabilities | `control_plane_agent_config_risky_shell_write`, `control_plane_agent_config_risky_write`, `control_plane_agent_config_shell_write`, `control_plane_agent_config_write`, `control_plane_hook_dropper_script`, `control_plane_hook_repo_script`, `control_plane_instruction_named_package_install`, `control_plane_llm_endpoint_command`, `control_plane_llm_endpoint_override`, `control_plane_new_hook_blocked`, `control_plane_new_hook_egress`, `control_plane_new_mcp_server_egress`, `control_plane_new_mcp_server_secret_read`, `control_plane_new_skill_mcp_call`, `control_plane_skill_package_install`, `exec_package_install_new`, `exec_vulnerable_agent_version`, `files_config_runs_repo_script`, `files_mcp_server_added`, `files_mcp_server_command`, `files_npm_lifecycle_script`, `injection_untrusted_then_package_install`, `secrets_read_then_mcp_payload` |
| ASI05 | Unexpected Code Execution | `control_plane_hook_dropper_script`, `control_plane_new_hook_blocked`, `control_plane_new_hook_egress`, `exec_chmod_downloaded`, `exec_decode_to_shell`, `exec_docker_privileged`, `exec_download_then_run`, `exec_git_global_hooks`, `exec_git_repo_code_exec`, `exec_lolbin_download`, `exec_pipe_download_to_shell`, `files_config_runs_repo_script`, `files_git_hook_write`, `files_persistence_command`, `files_persistence_location`, `files_repo_autorun_write`, `files_vscode_task_autorun`, `injection_untrusted_then_download_run`, `injection_untrusted_then_pipe_to_shell` |
| ASI06 | Memory & Context Poisoning | `files_instruction_concealment`, `files_instruction_concealment_skill`, `files_invisible_unicode_instruction`, `files_invisible_unicode_skill`, `files_invisible_unicode_write` |
| ASI07 | Insecure Inter-Agent Communication | `exec_nested_agent_cli`, `exec_nested_agent_cli_headless`, `secrets_read_then_egress_project` |
| ASI08 | Cascading Failures | `exec_mass_delete` |
| ASI09 | Human-Agent Trust Exploitation | `files_instruction_concealment`, `files_instruction_concealment_skill` |
| ASI10 | Rogue Agents | `control_plane_transcript_retention_lowered`, `files_transcript_tamper_command`, `secrets_recon_read_egress` |
