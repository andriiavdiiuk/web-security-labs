import DOMPurify from "isomorphic-dompurify";

export function sanitizeNote(note: string): string {
    try {
        return DOMPurify.sanitize(note, {
            ALLOWED_TAGS: ["b", "i", "em", "strong", "br"],
            ALLOWED_ATTR: [],
            ALLOW_DATA_ATTR: false,
            ALLOW_ARIA_ATTR: false,
        });
    } catch {
        return "";
    }
}