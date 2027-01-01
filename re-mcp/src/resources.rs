//! Read-only, paginated project resources.
use super::{McpServer, Page, Project, bookmarks, invalid_page, resource_result};
use serde_json::{Value, json};

impl McpServer {
    pub(super) fn read_resource(&self, uri: &str, id: Value) -> Value {
        let Some(project) = &self.project else {
            return json!({"jsonrpc":"2.0","id":id,"error":{"code":-32000,"message":"No project loaded"}});
        };
        let (resource, page) = if let Some((resource, query)) = uri.split_once('?') {
            let mut args = json!({});
            for pair in query.split('&') {
                let Some((key, value)) = pair.split_once('=') else {
                    return invalid_page(&id);
                };
                let Ok(n) = value.parse::<usize>() else {
                    return invalid_page(&id);
                };
                if !matches!(key, "offset" | "limit") || args.get(key).is_some() {
                    return invalid_page(&id);
                }
                args[key] = json!(n);
            }
            let Some(page) = Page::parse(&args) else {
                return invalid_page(&id);
            };
            (resource, page)
        } else {
            (uri, Page::default())
        };
        match resource {
            "sleuthre://project/functions" => {
                resource_result(&id, uri, &page.rows(project.functions.functions.values()))
            }
            "sleuthre://project/strings" => {
                resource_result(&id, uri, &page.rows(project.strings.strings.iter()))
            }
            "sleuthre://project/xrefs" => resource_result(
                &id,
                uri,
                &page.rows(project.xrefs.to_address_xrefs.values().flatten()),
            ),
            "sleuthre://project/imports" => {
                resource_result(&id, uri, &page.rows(project.imports.iter()))
            }
            "sleuthre://project/exports" => {
                resource_result(&id, uri, &page.rows(project.exports.iter()))
            }
            "sleuthre://project/bookmarks" => {
                resource_result(&id, uri, &page.rows(bookmarks(project)))
            }
            "sleuthre://project/comments" => {
                // Preserve the address-keyed JSON object used by existing clients.
                struct Comments<'a>(&'a Project, Page);
                impl serde::Serialize for Comments<'_> {
                    fn serialize<S: serde::Serializer>(
                        &self,
                        serializer: S,
                    ) -> std::result::Result<S::Ok, S::Error> {
                        serializer.collect_map(self.1.rows(self.0.comments().iter()).0)
                    }
                }
                resource_result(&id, uri, &Comments(project, page))
            }
            _ => {
                json!({"jsonrpc":"2.0","id":id,"error":{"code":-32601,"message":"Resource not found"}})
            }
        }
    }
}
