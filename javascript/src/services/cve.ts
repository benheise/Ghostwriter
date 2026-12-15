/// CVE identifier helpers shared by the collaboration server and the browser forms.

/**
 * A CVE identifier: the year, then a sequence number of four to nineteen ASCII digits.
 * The same bounds as `CVE_ID_PATTERN` in `ghostwriter/reporting/validators.py`.
 */
export const CVE_ID_PATTERN = /^CVE-[0-9]{4}-[0-9]{4,19}$/;

/** Characters that separate CVE identifiers typed or pasted into the editor. */
export const CVE_ID_DELIMITERS = "[,;\\s]+";

/** Upper-cases and trims a typed CVE identifier. */
export function normalizeCve(value: string): string {
    return value.trim().toUpperCase();
}

/** The year, and the sequence number without leading zeros (kept as text: it can exceed 2^53). */
function sortKey(cve: string): [number, string] {
    const [, year, number] = cve.split("-");
    return [parseInt(year, 10), number.replace(/^0+(?=[0-9])/, "")];
}

/**
 * Returns the valid CVE identifiers in `value`, normalized, de-duplicated, and sorted
 * by year and number. Anything that is not a CVE identifier is dropped.
 */
export function cleanCves(value: unknown): string[] {
    if (!Array.isArray(value)) return [];
    const valid = new Set<string>();
    for (const item of value) {
        if (typeof item !== "string") continue;
        const cve = normalizeCve(item);
        if (CVE_ID_PATTERN.test(cve)) valid.add(cve);
    }
    return Array.from(valid).sort((a, b) => {
        const [ay, an] = sortKey(a);
        const [by, bn] = sortKey(b);
        // Numbers of equal length compare correctly as text
        return ay - by || an.length - bn.length || (an < bn ? -1 : an > bn ? 1 : 0);
    });
}

/**
 * Prepares CVE identifiers for a GraphQL mutation. The generated types describe every
 * `jsonb` column as an object, but the `cves` column holds a JSON array.
 */
export function cvesToJsonb(cves: string[]): Record<string, unknown> {
    return cves as unknown as Record<string, unknown>;
}
