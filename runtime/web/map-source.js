import { Graph, Config } from '@antv/x6';
import { createGraph, deviceAttributes, edgeEndpoints, permissionColors, permissionLine, registerDeviceNode } from './graph.js';
Config.autoInsertCSS = false;
registerDeviceNode(Graph);

const palette = [
  {color: '#71889c', fill: '#f0f4f7', border: '#c4d1dc'},
  {color: '#93839b', fill: '#f5f1f6', border: '#d4c9da'},
];
function colorFor(ports, services = []) {
  const mask = (ports.includes(22) || services.includes("terminal") ? 1 : 0) | (ports.some(p => p === 3389 || p === 5900) ? 2 : 0) | (ports.some(p => ![22,3389,5900].includes(p)) || services.some(id => id !== "terminal") ? 4 : 0);
  return permissionColors[mask];
}
window.PortalMap = class {
  constructor(container, {onDevice, onPermission}) {
    this.container = container;
    this.onPermission = onPermission;
    this.positions = new Map();
    this.scope = null;
    this.needsFit = true;
    this.graph = createGraph(Graph, container, {
      validateConnection: ({sourceCell, targetCell}) => sourceCell !== targetCell && !!targetCell?.getData()?.editable,
      createEdge() { return this.createEdge({attrs: {line: permissionLine('#aaa', true)}, zIndex: 0, data: {draft: true}}); },
    });
    this.graph.on('node:click', ({node}) => onDevice(node.id));
    this.graph.on('edge:click', ({edge}) => onPermission(edge.getSourceCellId(), edge.getTargetCellId()));
    this.graph.on('edge:connected', ({edge, isNew}) => {
      if (!isNew) return;
      const source = edge.getSourceCellId(), target = edge.getTargetCellId();
      edge.remove();
      onPermission(source, target);
    });
    this.graph.on('node:change:position', ({node}) => {
      this.positions.set(node.id, node.position());
      try { localStorage.setItem('portal-map-positions:' + this.scope, JSON.stringify([...this.positions])); } catch {}
    });
    this.graph.on('scale', () => { document.getElementById('map-zoom-level').value = Math.round(this.graph.zoom() * 100) + '%'; });
  }
  update({scope, devices, edges}) {
    if (scope !== this.scope) {
      this.graph.clearCells();
      this.positions.clear();
      this.scope = scope;
      this.needsFit = true;
      try { this.positions = new Map(JSON.parse(localStorage.getItem('portal-map-positions:' + scope)) || []); } catch {}
    }
    const wanted = new Set(devices.map(d => d.id));
    for (const node of this.graph.getNodes()) if (!wanted.has(node.id)) node.remove();
    devices.forEach((device, index) => {
      const colors = palette[device.owned ? 0 : 1];
      let node = this.graph.getCellById(device.id);
      if (!node) {
        const saved = this.positions.get(device.id);
        const position = Number.isFinite(saved?.x) && Number.isFinite(saved?.y) ? saved : {x: 60 + index % 3 * 360, y: 70 + Math.floor(index / 3) * 300 + (index % 3 === 1 ? 150 : 0)};
        node = this.graph.addNode({id: device.id, shape: 'portal-device', ...position, zIndex: 1});
      }
      node.setData({editable: device.editable});
      const status = device.online ? 'Онлайн' : 'Офлайн';
      node.attr(deviceAttributes({device, colors, status, owner: device.owner, detail: device.local ? 'Это устройство' : '', wrap: true}));
      const view = this.graph.findViewByCell(node);
      if (view) { view.container.setAttribute('data-device', device.id); view.container.setAttribute('role', 'button'); view.container.setAttribute('tabindex', '0'); view.container.setAttribute('aria-label', device.name + ', ' + (device.online ? 'Онлайн' : 'Офлайн')); }
    });
    const edgeIds = new Set();
    for (const item of edges) {
      if (!wanted.has(item.source) || !wanted.has(item.target) || item.source === item.target) continue;
      const id = 'permission:' + item.source + ':' + item.target;
      edgeIds.add(id);
      let edge = this.graph.getCellById(id);
      if (!edge) edge = this.graph.addEdge({id, ...edgeEndpoints(this.graph, item.source, item.target)});
      // Opposite permissions need separate curves and labels.
      const reverse = edges.some(other => other.source === item.target && other.target === item.source);
      if (reverse) {
        const a = this.graph.getCellById(item.source).getBBox().center;
        const b = this.graph.getCellById(item.target).getBBox().center;
        const length = Math.hypot(b.x - a.x, b.y - a.y) || 1;
        edge.setVertices([{x: (a.x + b.x) / 2 - (b.y - a.y) / length * 30, y: (a.y + b.y) / 2 + (b.x - a.x) / length * 30}]);
      } else edge.setVertices([]);
      edge.setData(item);
      edge.attr('line', permissionLine(colorFor(item.tcp, item.services), item.pending));
    }
    for (const edge of this.graph.getEdges()) if (!edge.getData()?.draft && !edgeIds.has(edge.id)) edge.remove();
    this.reveal();
  }
  reveal() {
    requestAnimationFrame(() => {
      if (!this.container.clientWidth || !this.container.clientHeight) return;
      this.graph.resize(this.container.clientWidth, this.container.clientHeight);
      if (this.needsFit && this.graph.getNodes().length) { this.fit(); this.needsFit = false; }
    });
  }
  fit() { this.graph.zoomToFit({padding: {top: 65, right: 35, bottom: 35, left: 35}, maxScale: 1}); }
  zoom(delta) { this.graph.zoom(delta); }
  clear() { this.graph.clearCells(); this.positions.clear(); this.scope = null; this.needsFit = true; }
};
