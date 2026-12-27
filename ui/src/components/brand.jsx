/** Product identity. To use another logo, replace LogoMark and the favicon in index.html. */
export const COMPANY = "SQRTech";
export const PRODUCT = "SARA";

export const LogoMark = () => (
  <svg viewBox="0 0 24 24" aria-hidden="true">
    <path d="M3.5 3.5h13v13h-13z" fill="none" stroke="currentColor" strokeWidth="3" />
    <path d="M8 8h4v4H8z" fill="currentColor" />
    <path d="M18 18h4v4h-4z" fill="#5b86ff" />
  </svg>
);

export const Brand = () => (
  <div className="brand">
    <LogoMark />
    <div>
      <b>{COMPANY}</b>
      <span>{PRODUCT}</span>
    </div>
  </div>
);
