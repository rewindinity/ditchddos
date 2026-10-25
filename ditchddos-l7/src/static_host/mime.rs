use http::header::HeaderValue;
use std::path::Path;

#[must_use]
pub fn detect_mime_str(path: &Path) -> &'static str {
    let Some(raw_ext) = path.extension().and_then(|e| e.to_str()) else {
        return "application/octet-stream";
    };

    if raw_ext.len() > 16 {
        return "application/octet-stream";
    }

    let mut lower_buf = [0u8; 16];
    for (dst, src) in lower_buf.iter_mut().zip(raw_ext.as_bytes()) {
        *dst = src.to_ascii_lowercase();
    }
    let Ok(ext) = std::str::from_utf8(&lower_buf[..raw_ext.len()]) else {
        return "application/octet-stream";
    };

    match ext {
        "html" | "htm" => "text/html; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "js" | "mjs" => "application/javascript; charset=utf-8",
        "json" | "map" => "application/json; charset=utf-8",
        "webmanifest" => "application/manifest+json; charset=utf-8",
        "xml" => "application/xml; charset=utf-8",
        "svg" => "image/svg+xml",
        "txt" | "text" => "text/plain; charset=utf-8",
        "csv" => "text/csv; charset=utf-8",
        "md" => "text/markdown; charset=utf-8",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "avif" => "image/avif",
        "ico" => "image/x-icon",
        "woff2" => "font/woff2",
        "woff" => "font/woff",
        "ttf" => "font/ttf",
        "otf" => "font/otf",
        "eot" => "application/vnd.ms-fontobject",
        "wasm" => "application/wasm",
        "pdf" => "application/pdf",
        "mp4" => "video/mp4",
        "webm" => "video/webm",
        "mp3" => "audio/mpeg",
        "ogg" => "audio/ogg",
        "wav" => "audio/wav",
        "zip" => "application/zip",
        "gz" => "application/gzip",
        "tar" => "application/x-tar",
        _ => "application/octet-stream",
    }
}

#[must_use]
pub fn detect_mime_type(path: &Path) -> HeaderValue {
    HeaderValue::from_static(detect_mime_str(path))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_common_web_mime_types_case_insensitively() {
        assert_eq!(
            detect_mime_str(Path::new("index.HTML")),
            "text/html; charset=utf-8"
        );
        assert_eq!(
            detect_mime_str(Path::new("/assets/app.JS")),
            "application/javascript; charset=utf-8"
        );
        assert_eq!(
            detect_mime_str(Path::new("styles.css")),
            "text/css; charset=utf-8"
        );
        assert_eq!(detect_mime_str(Path::new("hero.webp")), "image/webp");
        assert_eq!(detect_mime_str(Path::new("font.WOFF2")), "font/woff2");
        assert_eq!(detect_mime_str(Path::new("icon.svg")), "image/svg+xml");
        assert_eq!(detect_mime_str(Path::new("favicon.ico")), "image/x-icon");
        assert_eq!(
            detect_mime_str(Path::new("unknown.custombin")),
            "application/octet-stream"
        );
    }
}
