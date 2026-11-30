const Redoc = (window as any).Redoc as { init: (spec: unknown, opts: unknown, el: HTMLElement | null) => void };

// The service serves its own OpenAPI document without a key; it comes through the console's loopback proxy.
const spec = await (await fetch("/v1/openapi.json")).json();
Redoc.init(spec, {
  hideDownloadButton: false,
  expandResponses: "200,202",
  theme: {
    // The brand has no red, green or blue: methods and statuses use plasma and blush tones.
    colors: {
      primary: { main: "#2A1520" }, text: { primary: "#140B10" },
      success: { main: "#2A1520" }, error: { main: "#8f5552" }, warning: { main: "#8f5552" },
      responses: { success: { color: "#2A1520", backgroundColor: "rgba(42,21,32,0.08)" }, error: { color: "#8f5552", backgroundColor: "rgba(201,142,139,0.15)" } },
      http: { get: "#4a2b39", post: "#2A1520", put: "#4a2b39", options: "#4a2b39", patch: "#4a2b39", delete: "#8f5552", basic: "#4a2b39", link: "#4a2b39", head: "#4a2b39" },
    },
    schema: { requireLabelColor: "#8f5552", typeNameColor: "#4a2b39" },
    typography: {
      fontFamily: "'Hanken Grotesk', sans-serif", fontSize: "15px",
      headings: { fontFamily: "'Newsreader', Georgia, serif", fontWeight: "500" },
      code: { fontFamily: "'Martian Mono', monospace", fontSize: "12.5px" },
    },
    sidebar: { backgroundColor: "#EADFD8", textColor: "#140B10" },
    rightPanel: { backgroundColor: "#1E1017", textColor: "#F2EAE3" },
    codeBlock: { backgroundColor: "#140B10" },
  },
}, document.getElementById("redoc"));
export {};
