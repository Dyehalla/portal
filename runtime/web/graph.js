const iconPaths = {
  apple: 'M17.1 12.4c0-2 1.6-3 1.7-3.1-1-1.4-2.5-1.6-3-1.6-1.3-.1-2.5.8-3.2.8-.6 0-1.6-.8-2.7-.8-1.4 0-2.7.8-3.4 2-1.5 2.5-.4 6.3 1 8.4.7 1 1.5 2.1 2.6 2 1-.1 1.4-.7 2.7-.7 1.2 0 1.6.7 2.7.7 1.1 0 1.8-1 2.5-2 .8-1.1 1.1-2.2 1.2-2.2-.1-.1-2.1-.8-2.1-3.5ZM15 6.4c.6-.8 1.1-1.8 1-2.9-.9 0-2 .6-2.7 1.4-.6.6-1.2 1.7-1 2.7 1 .1 2-.5 2.7-1.2Z',
  windows: 'M3 5.1 10.4 4v7.4H3Zm8.4-1.2L21 2.5v8.9h-9.6ZM3 12.5h7.4v7.4L3 18.8Zm8.4 0H21v8.9L11.4 20Z',
  linux: 'M12 2.5c-3 0-4 2.6-3.7 5.7-.1 1.9-2.5 4.1-2.5 7.6 0 2.8 2.6 4.9 6.2 4.9s6.2-2.1 6.2-4.9c0-3.5-2.4-5.7-2.5-7.6.3-3.1-.7-5.7-3.7-5.7ZM10 6a1 1 0 1 1 0 2 1 1 0 0 1 0-2Zm4 0a1 1 0 1 1 0 2 1 1 0 0 1 0-2Zm-2 2.2 2 1.3-2 1.2-2-1.2Zm0 3c2 0 3.6 2 3.6 4.4S14 19 12 19s-3.6-1-3.6-3.4 1.6-4.4 3.6-4.4Z',
  android: 'm7 4-1.3-2 .8-.5L8 3.6a9.7 9.7 0 0 1 8 0l1.5-2.1.8.5L17 4c2 1.3 3.5 3.3 3.7 5.7H3.3C3.5 7.3 5 5.3 7 4Zm1 2a.8.8 0 1 0 0 1.6A.8.8 0 0 0 8 6Zm8 0a.8.8 0 1 0 0 1.6A.8.8 0 0 0 16 6ZM4 11h16v7H4Zm2 6h3v5H6Zm9 0h3v5h-3Z',
}
export function registerDeviceNode(Graph) {
  Graph.registerNode('portal-device', {
    inherit: 'rect', width: 224, height: 100,
    markup: [
      { tagName: 'rect', selector: 'body' }, { tagName: 'rect', selector: 'iconBox' },
      { tagName: 'path', selector: 'osIcon' }, { tagName: 'text', selector: 'name' },
      { tagName: 'circle', selector: 'statusDot' }, { tagName: 'text', selector: 'status' },
      { tagName: 'path', selector: 'divider' }, { tagName: 'circle', selector: 'ownerDot' },
      { tagName: 'text', selector: 'owner' }, { tagName: 'text', selector: 'os' },
    ],
    attrs: {
      body: { rx: 8, ry: 8, strokeWidth: 1, magnet: false },
      iconBox: { x: 14, y: 15, width: 32, height: 32, rx: 6, fill: '#ffffffaa', stroke: 'none' },
      osIcon: { transform: 'translate(18,19)', fill: '#636970', stroke: 'none' },
      name: { refX: 57, refY: 25, fontSize: 12, fontWeight: 550, fill: '#343434', textAnchor: 'start' },
      statusDot: { cx: 60, cy: 46, r: 2.5 },
      status: { refX: 67, refY: 46, fontSize: 9, textAnchor: 'start', fill: '#858585' },
      divider: { d: 'M14 65H210', stroke: '#0000000b', strokeWidth: 1 },
      ownerDot: { cx: 18, cy: 82, r: 3 },
      owner: { refX: 27, refY: 82, fontSize: 9, fill: '#777', textAnchor: 'start' },
      os: { refX: 210, refY: 82, fontSize: 9, fill: '#999', textAnchor: 'end' },
    },
    ports: {
      groups: Object.fromEntries(['left', 'right', 'top', 'bottom'].map((side) => [side, {
        position: side, attrs: { circle: { r: 4, magnet: true, stroke: '#b9b9b9', strokeWidth: 1, fill: '#fff' } },
      }])),
      items: ['left', 'right', 'top', 'bottom'].map((side) => ({ id: side, group: side })),
    },
  }, true)
}

export function deviceAttributes({device, colors, status, owner, detail, wrap = false}) {
  const icon = iconPaths[device.icon];
  const nameWrap = wrap ? {textWrap: {width: 153, height: 24, ellipsis: true}} : {};
  const ownerWrap = wrap ? {textWrap: {width: 110, height: 18, ellipsis: true}} : {};
  return {
    body: {fill: colors.fill, stroke: colors.border},
    name: {text: device.name, ...nameWrap},
    status: {text: status, fill: device.online ? '#648471' : '#929292'},
    statusDot: {fill: device.online ? '#779582' : '#bbb'},
    osIcon: {d: icon || 'M3 4h18v13H3ZM8 21h8m-4-4v4', fill: icon ? '#636970' : 'none', stroke: icon ? 'none' : '#636970'},
    ownerDot: {fill: colors.color},
    owner: {text: owner, ...ownerWrap},
    os: {text: detail},
  };
}

export function createGraph(Graph, container, connecting, options = {}) {
  return new Graph({
    container, autoResize: true, async: false, background: {color: '#fcfcfc'},
    grid: {visible: true, size: 20, type: 'dot', args: {color: '#ddd', thickness: 1}},
    panning: {enabled: true, eventTypes: ['leftMouseDown', 'mouseWheelDown']},
    mousewheel: {enabled: true, minScale: .3, maxScale: 1.6, factor: 1.1},
    interacting: {edgeMovable: false, arrowheadMovable: false, vertexMovable: false, vertexAddable: false, vertexDeletable: false},
    connecting: {
      snap: {radius: 28}, allowBlank: false, allowLoop: false, allowMulti: false, allowEdge: false,
      allowNode: true, highlight: true, connector: {name: 'smooth'}, connectionPoint: 'boundary',
      ...connecting,
    },
    ...options,
  });
}

export function edgeEndpoints(graph, source, target, sourcePort, targetPort) {
  const a = graph.getCellById(source).getBBox().center;
  const b = graph.getCellById(target).getBBox().center;
  const [from, to] = Math.abs(a.y - b.y) > Math.abs(a.x - b.x)
    ? (a.y < b.y ? ['bottom', 'top'] : ['top', 'bottom'])
    : (a.x < b.x ? ['right', 'left'] : ['left', 'right']);
  return {
    source: {cell: source, port: sourcePort || from},
    target: {cell: target, port: targetPort || to},
    connector: 'smooth', zIndex: 0,
  };
}

export const permissionColors = ['#aaa', '#72848c', '#9b8797', '#8779a0', '#879477', '#658c86', '#ab9170', '#7e83a0'];

export function permissionLine(color, pending = false, strokeWidth = 1.8) {
  return {
    stroke: color, strokeWidth, strokeDasharray: pending ? '5 4' : '',
    targetMarker: {name: 'block', width: 7, height: 6}, strokeLinecap: 'round',
  };
}
