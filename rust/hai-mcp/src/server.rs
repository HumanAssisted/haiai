use jacs_mcp::JacsMcpServer;
use rmcp::model::{
    CallToolRequestParams, Implementation, InitializeResult, ListToolsResult,
    PaginatedRequestParams, ServerCapabilities, Tool, ToolsCapability,
};
use rmcp::service::RequestContext;
use rmcp::{ErrorData as McpError, RoleServer, ServerHandler};

use crate::context::HaiServerContext;
use crate::hai_tools;

pub struct HaiMcpServer {
    jacs: JacsMcpServer,
    context: HaiServerContext,
}

impl HaiMcpServer {
    pub fn new(jacs: JacsMcpServer, context: HaiServerContext) -> Self {
        Self { jacs, context }
    }

    /// Advertise only the JACS tools the embedded server will actually
    /// dispatch under its active runtime profile.
    ///
    /// `JacsMcpServer::tools()` is the full compiled-in inventory kept for
    /// contract snapshots. Since JACS 0.11.4 every tool outside the active
    /// profile is refused at dispatch with `LOCAL_SIGNING_NOT_AUTHORIZED`, so
    /// listing the full inventory would advertise capabilities this process
    /// does not have. `active_tools()` is the fail-closed surface.
    fn combined_tools(&self) -> Vec<Tool> {
        let mut tools: Vec<Tool> = self
            .jacs
            .active_tools()
            .into_iter()
            .filter(|tool| tool.name != "jacs_memory_save")
            .collect();
        tools.extend(hai_tools::definitions());
        tools
    }
}

impl ServerHandler for HaiMcpServer {
    fn get_info(&self) -> InitializeResult {
        let mut implementation = Implementation::new("hai-mcp", env!("CARGO_PKG_VERSION"));
        implementation.title = Some("HAIAI MCP Server".to_string());
        implementation.website_url = Some(haiai::DEFAULT_BASE_URL.to_string());

        let capabilities = ServerCapabilities::builder()
            .enable_tools_with({
                let mut tools = ToolsCapability::default();
                tools.list_changed = Some(false);
                tools
            })
            .build();

        InitializeResult::new(capabilities)
            .with_server_info(implementation)
            .with_instructions(
                "This MCP server runs locally over stdio only. It embeds the canonical JACS MCP \
                 server in-process and adds HAI platform tools for registration, authenticated \
                 agent operations, and mailbox/email workflows. The JACS profile limits only \
                 embedded jacs_* tools: the CLI requests local-sign from its loaded signed config \
                 and falls back to verify-only if JACS refuses. HAI platform tools retain their \
                 separate configured permissions, including API requests and existing email, media \
                 and storage operations. Local agent signatures are not per-action human approval.",
            )
    }

    async fn list_tools(
        &self,
        _request: Option<PaginatedRequestParams>,
        _context: RequestContext<RoleServer>,
    ) -> Result<ListToolsResult, McpError> {
        Ok(ListToolsResult {
            tools: self.combined_tools(),
            ..Default::default()
        })
    }

    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        context: RequestContext<RoleServer>,
    ) -> Result<rmcp::model::CallToolResponse, McpError> {
        if request.name.as_ref() == "jacs_memory_save" {
            return Err(McpError::invalid_request(
                "jacs_memory_save is hidden in hai-mcp; use hai_save_memory",
                None,
            ));
        }

        if hai_tools::has_tool(request.name.as_ref()) {
            let name = request.name.to_string();
            return hai_tools::dispatch(&self.context, &name, request.arguments)
                .await
                .map(Into::into);
        }

        // NOTE: JACS document operations (sign, verify, search, store) are synchronous.
        // In a long-running async MCP server, they should be wrapped in spawn_blocking
        // inside the jacs-mcp tool handlers to avoid blocking the tokio runtime.
        // See SDK Issue 014.
        self.jacs.call_tool(request, context).await
    }
}
