/** Preferences kept in this browser. Storage can be blocked, so failures are ignored. */
export const storage = {
  get(key, fallback) {
    try {
      return localStorage.getItem(key) || fallback;
    } catch (e) {
      return fallback;
    }
  },
  set(key, value) {
    try {
      localStorage.setItem(key, value);
    } catch (e) {
      /* preference is not remembered */
    }
  },
};
