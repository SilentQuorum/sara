const { useRef } = React;
const CLICK_TOLERANCE = 4; // pixels of movement before a press counts as a drag

/**
 * Draggable, selectable nodes in an SVG of the given size.
 * Spread `svg` on the <svg> and `node(id)` on each node's <g>.
 */
export function useDrag(width, height, setPositions, onPick) {
  const press = useRef(null);
  const element = useRef();

  const move = (e) => {
    const p = press.current;
    if (!p) return;
    const distance = Math.abs(e.clientX - p.x) + Math.abs(e.clientY - p.y);
    if (!p.moved && distance < CLICK_TOLERANCE) return;
    p.moved = true;
    // the drawing keeps its proportions, so it may be centred inside the element
    const box = element.current.getBoundingClientRect();
    const scale = Math.min(box.width / width, box.height / height);
    const left = box.left + (box.width - width * scale) / 2;
    const top = box.top + (box.height - height * scale) / 2;
    const position = [(e.clientX - left) / scale, (e.clientY - top) / scale];
    setPositions((all) => ({ ...all, [p.id]: position }));
  };
  const release = () => {
    const p = press.current;
    press.current = null;
    if (p && !p.moved) onPick(p.id);
  };

  return {
    svg: {
      ref: element,
      viewBox: `0 0 ${width} ${height}`,
      className: "map",
      onPointerMove: move,
      onPointerUp: release,
      onPointerLeave: () => { press.current = null; },
    },
    node: (id) => ({
      style: { cursor: "grab" },
      tabIndex: 0,
      role: "button",
      onPointerDown: (e) => {
        e.preventDefault();
        press.current = { id, moved: false, x: e.clientX, y: e.clientY };
      },
      onKeyDown: (e) => e.key === "Enter" && onPick(id),
    }),
  };
}
