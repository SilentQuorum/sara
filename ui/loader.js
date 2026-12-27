/* Loads the modules in src/ straight from disk, so there is no build step.
 *
 * Each file is compiled in the browser by Babel (JSX to JavaScript, import/export
 * to CommonJS) and then run once, after the files it imports have been fetched.
 * Import paths must be relative and include the file extension.
 */
(() => {
  const modules = new Map(); // path -> { code, exports, started }

  const resolve = (from, spec) => new URL(spec, new URL(from, location.origin)).pathname;

  async function load(path) {
    if (modules.has(path)) return;
    const module = { code: "", exports: {}, started: false };
    modules.set(path, module);
    const response = await fetch(path);
    if (!response.ok) throw new Error(`${path} could not be loaded (HTTP ${response.status})`);
    module.code = Babel.transform(await response.text(), {
      filename: path,
      presets: [["react", { runtime: "classic" }]],
      plugins: ["transform-modules-commonjs"],
      retainLines: true, // error messages point at the real source line
    }).code;
    const imports = [...module.code.matchAll(/\brequire\("(\.[^"]+)"\)/g)];
    await Promise.all(imports.map(([, spec]) => load(resolve(path, spec))));
  }

  function run(path) {
    const module = modules.get(path);
    if (!module.started) {
      module.started = true;
      const wrapped = `(function (require, exports) {${module.code}\n})\n//# sourceURL=${path}`;
      (0, eval)(wrapped)((spec) => run(resolve(path, spec)), module.exports);
    }
    return module.exports;
  }

  const entry = document.currentScript.dataset.entry;
  load(entry)
    .then(() => run(entry))
    .catch((error) => {
      console.error(error);
      const root = document.getElementById("root");
      root.style.padding = "24px";
      root.textContent = `The dashboard could not start: ${error.message}`;
    });
})();
