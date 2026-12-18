// Wraps each markdown table in a scroll container so the table itself can lay
// out at the column width and wrap its text, scrolling sideways only when even
// wrapped it cannot fit. Tables with many columns are marked wide, which lets
// their page use a wider content column (see starlight.css).
const WIDE_COLUMNS = 5;

function columnCount(table) {
  const rows = [];
  const walk = (node) => {
    if (node.type === "element" && node.tagName === "tr") rows.push(node);
    for (const child of node.children ?? []) walk(child);
  };
  walk(table);
  const first = rows[0];
  if (!first) return 0;
  return first.children.filter((c) => c.type === "element" && (c.tagName === "th" || c.tagName === "td")).length;
}

// Tables with at most this many columns have room to keep names whole. With
// more, whole names in several columns no longer fit the content column, and
// the table would scroll sideways on a desktop screen.
const ROOMY_COLUMNS = 3;

// Code no longer than this stays on one line inside a roomy table. A name such as
// `FibrilAttentionCritical` or `settings.view` is read as one word, and split
// across lines it reads as two. Longer code, such as a path or a metric with
// its labels, may still wrap so that it cannot force the table to scroll.
const WHOLE_CODE_CHARS = 24;

function textOf(node) {
  if (node.type === "text") return node.value;
  return (node.children ?? []).map(textOf).join("");
}

function keepShortCodeWhole(node) {
  for (const child of node.children ?? []) {
    if (child.type !== "element") continue;
    if (child.tagName === "code" && textOf(child).length <= WHOLE_CODE_CHARS) {
      const existing = child.properties?.className ?? [];
      child.properties = { ...child.properties, className: [...existing, "table-token"] };
    } else {
      keepShortCodeWhole(child);
    }
  }
}

export default function rehypeWrapTables() {
  return (tree) => {
    const visit = (node) => {
      const children = node.children;
      if (!children) return;
      for (let i = 0; i < children.length; i++) {
        const child = children[i];
        if (child.type === "element" && child.tagName === "table") {
          const columns = columnCount(child);
          const classes = ["table-wrap"];
          if (columns <= ROOMY_COLUMNS) {
            keepShortCodeWhole(child);
            classes.push("table-wrap-roomy");
          }
          if (columns >= WIDE_COLUMNS) classes.push("table-wrap-wide");
          children[i] = {
            type: "element",
            tagName: "div",
            properties: { className: classes },
            children: [child],
          };
        } else {
          visit(child);
        }
      }
    };
    visit(tree);
  };
}
