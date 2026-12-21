(function attachActivity(root, factory) {
  "use strict";

  const api = factory();
  if (typeof module === "object" && module.exports) {
    module.exports = api;
  } else {
    root.PkggateActivity = api;
  }
})(typeof globalThis !== "undefined" ? globalThis : this, () => {
  "use strict";

  function normalized(value) {
    return String(value ?? "").trim().toLowerCase();
  }

  function searchableText(event) {
    const packageName = String(event.package ?? "");
    const version = String(event.version ?? "");
    return [
      packageName,
      version,
      `${packageName}@${version}`,
      event.ecosystem,
      event.rule,
      event.reason,
      event.action,
      event.request_kind,
    ].map(normalized).join(" ");
  }

  function filterEvents(events, query) {
    const terms = normalized(query).split(/\s+/).filter(Boolean);
    if (terms.length === 0) return [...events];

    return events.filter((event) => {
      const haystack = searchableText(event);
      return terms.every((term) => haystack.includes(term));
    });
  }

  function paginate(events, requestedPage, requestedPageSize) {
    const numericSize = Number(requestedPageSize);
    const pageSize = Number.isFinite(numericSize)
      ? Math.min(50, Math.max(10, Math.trunc(numericSize)))
      : 10;
    const pageCount = Math.max(1, Math.ceil(events.length / pageSize));
    const numericPage = Number(requestedPage);
    const requested = Number.isFinite(numericPage) ? Math.trunc(numericPage) : 1;
    const page = Math.min(pageCount, Math.max(1, requested || 1));
    const offset = (page - 1) * pageSize;

    return {
      events: events.slice(offset, offset + pageSize),
      page,
      pageCount,
      pageSize,
      total: events.length,
      start: events.length === 0 ? 0 : offset + 1,
      end: Math.min(offset + pageSize, events.length),
    };
  }

  return { filterEvents, paginate };
});
