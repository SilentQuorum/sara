/** Line icons on a 24 by 24 grid, keyed by name. Navigation icons use the page id. */
const PATHS = {
  overview: "M3 3h7v8H3zM14 3h7v5h-7zM14 12h7v9h-7zM3 15h7v6H3z",
  live: "M2 12h4l3-8 5 16 3-8h5",
  findings: "M5 21V4M5 4h13l-3 4.5L18 13H5",
  reports: "M6 2h8l5 5v15H6zM14 2v6h5M9 13h7M9 17h7",
  assets: "M3 4h18v6H3zM3 14h18v6H3zM7 7h.01M7 17h.01",
  maps: "M12 3a2 2 0 1 0 0 4 2 2 0 0 0 0-4M5 17a2 2 0 1 0 0 4 2 2 0 0 0 0-4M19 17a2 2 0 1 0 0 4 2 2 0 0 0 0-4M11 7l-5 10M13 7l5 10",
  knowledge: "M4 4h6a2 2 0 0 1 2 2v14a2 2 0 0 0-2-2H4zM20 4h-6a2 2 0 0 0-2 2v14a2 2 0 0 1 2-2h6z",
  toolkit: "M14.5 6.5a4 4 0 0 0-5 5L3 18l3 3 6.500-6.500a4 4 0 0 0 5-5L15 12l-3-3z",
  scope: "M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18M12 8a4 4 0 1 0 0 8 4 4 0 0 0 0-8M12 1v4M12 19v4M1 12h4M19 12h4",
  schedules: "M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18M12 7v5l3.500 2",
  policy: "M12 2l8 3v6c0 5-3.500 9-8 11-4.500-2-8-6-8-11V5z",
  settings: "M4 7h10M18 7h2M4 17h2M10 17h10M16 5v4M8 15v4",
  health: "M4 20V10M10 20V4M16 20v-7M22 20H2",
  operations: "M5 3v7M5 14v7M2 12h6M12 3v3M12 10v11M9 8h6M19 3v11M19 18v3M16 16h6",
  lab: "M9 3h6M10 3v6L4.500 19a1.500 1.500 0 0 0 1.500 2h12a1.500 1.500 0 0 0 1.500-2L14 9V3",
  plus: "M12 5v14M5 12h14",
  menu: "M4 6h16M4 12h16M4 18h16",
  theme: "M12 3a9 9 0 1 0 0 18zM12 3a9 9 0 0 1 0 18",
  download: "M12 3v12M7 11l5 5 5-5M4 21h16",
};

export const Icon = ({ name }) => (
  <svg
    viewBox="0 0 24 24"
    fill="none"
    stroke="currentColor"
    strokeWidth="1.8"
    strokeLinecap="round"
    strokeLinejoin="round"
    aria-hidden="true"
  >
    <path d={PATHS[name]} />
  </svg>
);
