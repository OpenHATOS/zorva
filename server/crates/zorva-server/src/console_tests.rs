//! Each page of the console has a route on the server.

use std::path::Path;

use axum::{
    Router,
    body::Body,
    http::{Request, StatusCode},
};
use tower::ServiceExt;

/// Finds the pages below `directory`, as Nuxt route paths.
fn pages(directory: &Path, prefix: &str, found: &mut Vec<String>) {
    for entry in std::fs::read_dir(directory).unwrap() {
        let path = entry.unwrap().path();
        let name = path.file_stem().unwrap().to_str().unwrap();
        if path.is_dir() {
            pages(&path, &format!("{prefix}/{name}"), found);
        } else if name == "index" {
            found.push(if prefix.is_empty() {
                "/".to_owned()
            } else {
                prefix.to_owned()
            });
        } else {
            found.push(format!("{prefix}/{name}"));
        }
    }
}

#[tokio::test]
async fn a_direct_link_to_each_console_page_works() {
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../console/pages");
    let mut routes = Vec::new();
    pages(&source, "", &mut routes);
    assert!(routes.contains(&"/devices/[id]".to_owned()), "{routes:?}");

    // `nuxt generate` writes one file for each fixed page, and 200.html for the others.
    let output = std::env::temp_dir().join(format!("zorva-console-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir(&output).unwrap();
    std::fs::write(output.join("200.html"), "page").unwrap();
    for route in routes.iter().filter(|route| !route.contains('[')) {
        let directory = output.join(route.trim_start_matches('/'));
        std::fs::create_dir_all(&directory).unwrap();
        std::fs::write(directory.join("index.html"), "page").unwrap();
    }
    let app = super::with_console(Router::new(), &output);
    let mut missing = Vec::new();
    for route in &routes {
        let uri = route.replace("[id]", "abc");
        let request = Request::get(&uri).body(Body::empty()).unwrap();
        let response = app.clone().oneshot(request).await.unwrap();
        if response.status() != StatusCode::OK {
            missing.push(uri);
        }
    }
    std::fs::remove_dir_all(&output).unwrap();
    missing.sort();
    assert_eq!(missing, Vec::<String>::new());
}
