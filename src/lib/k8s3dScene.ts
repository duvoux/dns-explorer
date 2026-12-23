// /k8s 3D view, the Babylon.js part (loaded on demand by k8s3d.ts): nodes are glossy platforms, pods glowing
// capsules stacked on their node, services hubs floating above their pods with links and moving "traffic" dots.
// Pods glide to their new place on each refresh, appear and vanish smoothly, so a rolling update can be watched.

import { Engine } from '@babylonjs/core/Engines/engine';
import { Scene } from '@babylonjs/core/scene';
import { ArcRotateCamera } from '@babylonjs/core/Cameras/arcRotateCamera';
import { HemisphericLight } from '@babylonjs/core/Lights/hemisphericLight';
import { DirectionalLight } from '@babylonjs/core/Lights/directionalLight';
import { Color3, Color4 } from '@babylonjs/core/Maths/math.color';
import { Matrix, Quaternion, Vector3 } from '@babylonjs/core/Maths/math.vector';
import { Mesh } from '@babylonjs/core/Meshes/mesh';
import { VertexBuffer } from '@babylonjs/core/Buffers/buffer';
import type { LinesMesh } from '@babylonjs/core/Meshes/linesMesh';
import { CreateBox } from '@babylonjs/core/Meshes/Builders/boxBuilder';
import { CreateCapsule } from '@babylonjs/core/Meshes/Builders/capsuleBuilder';
import { CreateCylinder } from '@babylonjs/core/Meshes/Builders/cylinderBuilder';
import { CreatePlane } from '@babylonjs/core/Meshes/Builders/planeBuilder';
import { CreateGround } from '@babylonjs/core/Meshes/Builders/groundBuilder';
import { CreateLineSystem } from '@babylonjs/core/Meshes/Builders/linesBuilder';
import { CreatePolyhedron } from '@babylonjs/core/Meshes/Builders/polyhedronBuilder';
import { CreateTorus } from '@babylonjs/core/Meshes/Builders/torusBuilder';
import { CreateSphere } from '@babylonjs/core/Meshes/Builders/sphereBuilder';
import { PBRMaterial } from '@babylonjs/core/Materials/PBR/pbrMaterial';
import { StandardMaterial } from '@babylonjs/core/Materials/standardMaterial';
import { DynamicTexture } from '@babylonjs/core/Materials/Textures/dynamicTexture';
import { Texture } from '@babylonjs/core/Materials/Textures/texture';
import { ImageProcessingConfiguration } from '@babylonjs/core/Materials/imageProcessingConfiguration';
import { GlowLayer } from '@babylonjs/core/Layers/glowLayer';
import { PointerEventTypes } from '@babylonjs/core/Events/pointerEvents';
import '@babylonjs/core/Meshes/thinInstanceMesh';
import '@babylonjs/core/Materials/Textures/Loaders/envTextureLoader';
import '@babylonjs/core/Layers/effectLayerSceneComponent';
import '@babylonjs/core/Culling/ray';

import { controlRoom, PAL3D as PAL } from './render3d';
import { spin, spinControl } from './spin';
import { attachEnvironment } from './envPicker';
import { background, backgroundControl } from './viewBackground';
import '@babylonjs/core/Helpers/sceneHelpers';
export type PodState = 'ok' | 'warn' | 'bad' | 'pending' | 'done' | 'term';
/** node: the platform (a node, or a group: namespace, workload…); h: height factor for the chosen measure (1 = none) */
export interface Pod3D { id: string; ns: string; name: string; node: string | null; state: PodState; sort: string; h: number; data: unknown }
export interface Node3D { name: string; state: 'ok' | 'warn' | 'bad'; cpu: number | null; mem: number | null; sub: string; data: unknown }
/** ext: an address outside the cluster (flows view), drawn as a gold hub on a ring round the platforms */
export interface Svc3D { id: string; ns: string; name: string; pods: { id: string; ready: boolean }[]; data: unknown; ext?: boolean }
export type FlowVerdict = 'ok' | 'retrans' | 'unreplied' | 'dropped' | 'denied';
/** A real traffic flow between two objects of the world: an arc whose moving dots follow the volume (rate 0..1) */
export interface Flow3D { id: string; from: { kind: 'pod' | 'svc' | 'node'; id: string }; to: { kind: 'pod' | 'svc' | 'node'; id: string }; rate: number; verdict: FlowVerdict }
export interface World { nodes: Node3D[]; pods: Pod3D[]; svcs: Svc3D[]; waiting: string; flows?: Flow3D[] }
export type Pick3D = { kind: 'pod'; pod: Pod3D } | { kind: 'node'; node: Node3D } | { kind: 'svc'; svc: Svc3D } | null;

export interface SceneOpts {
  /** capsule (pods) or disk (Ceph OSDs) */
  shape?: 'capsule' | 'disk';
  /** names of the two platform gauges (default cpu / mem) */
  gauges?: [string, string];
  /** a gauge turns red past this ratio (default 0.85) */
  gaugeRed?: number;
  /** name tags over the hubs (Ceph pools; too many for Kubernetes services) */
  hubLabels?: boolean;
  /** flows view: no decorative service → pod traffic, World.flows drawn instead */
  flows?: boolean;
  lite: boolean;
  reducedMotion: boolean;
  envUrl: string;
  onHover: (p: Pick3D, x: number, y: number) => void;
  onSelect: (p: Pick3D) => void;
}

export interface Cluster3DScene {
  update(w: World): void;
  select(kind: 'pod' | 'node' | 'svc', id: string, fly?: boolean): void;
  showServices(on: boolean): void;
  /** flows view: only these flows stay bright (null: all) */
  focusFlows(ids: string[] | null): void;
  home(): void;
  start(): void;
  stop(): void;
  dispose(): void;
  /** "WebGL2 · ANGLE (Intel, …)" for the diagnostic line */
  info(): string;
}

export const FLOW_COLORS: Record<FlowVerdict, string> = { ok: PAL.link, retrans: PAL.warn, unreplied: PAL.pending, dropped: PAL.bad, denied: PAL.denied };
const VERDICTS = Object.keys(FLOW_COLORS) as FlowVerdict[];
const ARC = 14; // segments per flow arc
const STATES: PodState[] = ['ok', 'warn', 'bad', 'pending', 'done', 'term'];
const SP = 0.85;          // pod spacing on a platform
const POD_H = 1.1;        // capsule height
const TOP = 0.6;          // platform height
const MAX_LINKS = 3000;

const c3 = (hex: string) => Color3.FromHexString(hex);

interface PodVis { p: Pod3D; pos: Vector3; goal: Vector3; s: number; sGoal: number; h: number; dead: boolean; born: number }
interface NodeVis {
  n: Node3D; box: Mesh; rim: Mesh[]; label: Mesh; tex: DynamicTexture; text: string;
  cpu: Mesh; mem: Mesh; cpuT: Mesh; memT: Mesh; cpuL: Tag; memL: Tag; x: number; z: number;
}
interface Tag { plane: Mesh; tex: DynamicTexture; text: string }
interface HubVis { s: Svc3D; pos: Vector3; goal: Vector3; bad: boolean; tag?: Tag }

export function createClusterScene(canvas: HTMLCanvasElement, o: SceneOpts): Cluster3DScene {
  const engine = new Engine(canvas, true, { stencil: true, preserveDrawingBuffer: false, powerPreference: 'high-performance' }, true);
  // Sharp text on high-DPI screens; light mode caps the resolution lower to spare the GPU
  engine.setHardwareScalingLevel(1 / Math.min(window.devicePixelRatio || 1, o.lite ? 1.25 : 1.75));
  const scene = new Scene(engine);
  scene.clearColor = Color4.FromHexString(`${PAL.bg}ff`);
  scene.skipPointerMovePicking = true;
  scene.fogMode = Scene.FOGMODE_EXP2;
  scene.fogColor = c3(PAL.bg);
  scene.fogDensity = 0.0045;

  // Look: studio environment for the reflections, ACES tone mapping
  // the reflections' image: the page's, the bridge's or the visitor's own (lib/envPicker.ts, 🖼 over the scene)
  const envOff = attachEnvironment(scene, canvas, o.envUrl, 0.9, () => void paintBg());
  // background: none, a picture behind a transparent scene, or the reflection image as a sky (lib/viewBackground.ts)
  let sky: Mesh | null = null;
  let bgGen = 0;
  // set once the ground exists: with a background, the fog is off and the ground fades out to let it show
  let groundForBg: ((on: boolean) => void) | null = null;
  async function paintBg() {
    const g = ++bgGen;
    const pic = background.mode === 'image' ? await background.picture() : null;
    if (g !== bgGen || scene.isDisposed) return;
    sky?.dispose(false, true);
    sky = null;
    scene.clearColor = Color4.FromHexString(`${PAL.bg}${pic ? '00' : 'ff'}`);
    const shown = !!pic || (background.mode === 'reflection' && !!scene.environmentTexture);
    scene.fogEnabled = !shown;
    groundForBg?.(shown);
    if (background.mode === 'reflection' && scene.environmentTexture) {
      sky = scene.createDefaultSkybox(scene.environmentTexture, true, 1500, 0.15, false);
      if (sky?.material) {
        const m = sky.material as PBRMaterial;
        m.fogEnabled = false;
        m.environmentIntensity = 1 - background.veil;
      }
    }
  }
  const bgOffSub = background.on(() => void paintBg());
  const bgOffCtl = backgroundControl(canvas, true);
  const ip = scene.imageProcessingConfiguration;
  ip.toneMappingEnabled = true;
  ip.toneMappingType = ImageProcessingConfiguration.TONEMAPPING_ACES;
  ip.exposure = 1.1;
  ip.vignetteEnabled = !o.lite;
  ip.vignetteWeight = 1.6;
  ip.vignetteColor = new Color4(0, 0, 0, 0);

  const camera = new ArcRotateCamera('cam', -Math.PI / 2 + 0.55, 0.95, 40, Vector3.Zero(), scene);
  camera.attachControl(canvas, true);
  camera.wheelDeltaPercentage = 0.01;
  camera.pinchDeltaPercentage = 0.01;
  camera.panningSensibility = 60;
  camera.lowerRadiusLimit = 4;
  camera.upperRadiusLimit = 700;
  camera.upperBetaLimit = 1.45;
  camera.lowerBetaLimit = 0.08;
  camera.minZ = 0.2;
  camera.maxZ = 3000;
  // Keyboard, to go with the mouse: arrows pan along the screen (left/right, up/down),
  // shift+arrows rotate, +/- zoom. Active while the pointer is over the canvas or the
  // last click was in it, never while typing in a field. Babylon's own arrow input
  // (rotation, only once the canvas has focus) is removed.
  camera.inputs.removeByType('ArcRotateCameraKeyboardMoveInput');
  const held = new Set<string>();
  let keyShift = false, pointerOver = false, clickedIn = false;
  const ARROWS = new Set(['ArrowLeft', 'ArrowRight', 'ArrowUp', 'ArrowDown']);
  const typing = (t: EventTarget | null) => t instanceof HTMLElement
    && (t.isContentEditable || /^(INPUT|TEXTAREA|SELECT)$/.test(t.tagName));
  const keysLive = () => (pointerOver || clickedIn) && canvas.getClientRects().length > 0;
  const onKeyDown = (e: KeyboardEvent) => {
    if (e.ctrlKey || e.metaKey || e.altKey || typing(e.target) || !keysLive()) return;
    const zoom = e.key === '+' || e.key === '=' ? 0.88 : e.key === '-' || e.key === '_' ? 1 / 0.88 : 0;
    if (!ARROWS.has(e.code) && !zoom) return;
    e.preventDefault();
    e.stopPropagation();
    keyShift = e.shiftKey;
    if (zoom) {
      fly = null;
      camera.radius = Math.min(camera.upperRadiusLimit!, Math.max(camera.lowerRadiusLimit!, camera.radius * zoom));
    } else {
      held.add(e.code);
      // a quick tap can end before the next frame: move a small step right away
      if (!e.repeat) keyMove(0.06, new Set([e.code]));
    }
    camera.autoRotationBehavior?.resetLastInteractionTime();
  };
  const onKeyUp = (e: KeyboardEvent) => { held.delete(e.code); keyShift = e.shiftKey; };
  const onDown = (e: PointerEvent) => { clickedIn = e.target === canvas; };
  const onBlur = () => held.clear();
  window.addEventListener('keydown', onKeyDown, true);
  window.addEventListener('keyup', onKeyUp, true);
  window.addEventListener('pointerdown', onDown, true);
  window.addEventListener('blur', onBlur);
  canvas.addEventListener('pointerenter', () => { pointerOver = true; });
  canvas.addEventListener('pointerleave', () => { pointerOver = false; });
  const keyMove = (dt: number, keys: Set<string> = held) => {
    const dx = (keys.has('ArrowRight') ? 1 : 0) - (keys.has('ArrowLeft') ? 1 : 0);
    const dy = (keys.has('ArrowUp') ? 1 : 0) - (keys.has('ArrowDown') ? 1 : 0);
    if (!dx && !dy) return;
    fly = null;
    camera.autoRotationBehavior?.resetLastInteractionTime();
    if (keyShift) {
      camera.alpha -= dx * dt * 1.4;
      camera.beta = Math.min(camera.upperBetaLimit!, Math.max(camera.lowerBetaLimit!, camera.beta - dy * dt * 0.9));
      return;
    }
    // speed scales with the distance, so it feels the same zoomed in or out
    const sp = camera.radius * dt * 0.75;
    camera.target.addInPlace(camera.getDirection(Vector3.Right()).scaleInPlace(dx * sp))
      .addInPlace(camera.getDirection(Vector3.Up()).scaleInPlace(dy * sp));
  };

  // auto-rotation: paused or not and how fast, shared by every explorer (lib/spin.ts)
  camera.useAutoRotationBehavior = true;
  const ar = camera.autoRotationBehavior!;
  ar.idleRotationWaitTime = 6000;
  ar.idleRotationSpinupTime = 3000;
  const spinSpeed = () => { ar.idleRotationSpeed = 0.04 * spin.factor(); };
  spinSpeed();
  const spinOffSub = spin.on(spinSpeed);
  const spinOffCtl = spinControl(canvas);

  const hemi = new HemisphericLight('hemi', new Vector3(0, 1, 0), scene);
  hemi.intensity = 0.25;
  hemi.groundColor = c3('#0b1220');
  const sun = new DirectionalLight('sun', new Vector3(-0.4, -1, 0.3), scene);
  sun.intensity = 1.4;

  const glow = o.lite || controlRoom() ? null : new GlowLayer('glow', scene, { mainTextureRatio: 0.5, blurKernelSize: 48 });
  if (glow) glow.intensity = 0.85;

  // Ground: dark, slightly glossy, with a faint grid fading into the fog
  const gridTex = new DynamicTexture('grid', { width: 256, height: 256 }, scene, true);
  {
    const g = gridTex.getContext() as CanvasRenderingContext2D;
    g.fillStyle = PAL.ground; g.fillRect(0, 0, 256, 256);
    g.strokeStyle = PAL.grid; g.lineWidth = 2; g.strokeRect(1, 1, 254, 254);
    g.strokeStyle = PAL.gridFine; g.lineWidth = 1;
    g.beginPath(); g.moveTo(128, 0); g.lineTo(128, 256); g.moveTo(0, 128); g.lineTo(256, 128); g.stroke();
    gridTex.update();
  }
  gridTex.wrapU = gridTex.wrapV = Texture.WRAP_ADDRESSMODE;
  gridTex.uScale = gridTex.vScale = 1600 / 8;
  gridTex.anisotropicFilteringLevel = 8;
  const ground = CreateGround('ground', { width: 1600, height: 1600 }, scene);
  const groundMat = new PBRMaterial('groundMat', scene);
  groundMat.albedoTexture = gridTex;
  groundMat.metallic = 0.2;
  groundMat.roughness = 0.45;
  groundMat.environmentIntensity = 0.35;
  ground.material = groundMat;
  ground.position.y = -0.01;
  ground.isPickable = false;
  // a radial fade (opaque in the middle, transparent at the edge), used only when a background shows behind the scene
  let fade: DynamicTexture | null = null;
  groundForBg = on => {
    if (on && !fade) {
      fade = new DynamicTexture('groundFade', { width: 256, height: 256 }, scene, true);
      const g = fade.getContext() as CanvasRenderingContext2D;
      const r = g.createRadialGradient(128, 128, 0, 128, 128, 128);
      r.addColorStop(0, 'rgba(255,255,255,1)'); r.addColorStop(0.45, 'rgba(255,255,255,0.9)'); r.addColorStop(1, 'rgba(255,255,255,0)');
      g.fillStyle = r; g.fillRect(0, 0, 256, 256);
      fade.hasAlpha = true;
      fade.update();
    }
    groundMat.opacityTexture = on ? fade : null;
    groundMat.alpha = on ? 0.35 : 1; // the grid stays, the picture shows through
    groundMat.transparencyMode = on ? PBRMaterial.PBRMATERIAL_ALPHABLEND : PBRMaterial.PBRMATERIAL_OPAQUE;
  };
  void paintBg();

  // ── Materials ──
  const platMat = new PBRMaterial('plat', scene);
  platMat.albedoColor = c3(PAL.plate);
  platMat.metallic = 0.6;
  platMat.roughness = 0.32;
  platMat.environmentIntensity = 0.35;
  platMat.clearCoat.isEnabled = true;
  platMat.clearCoat.intensity = 0.9;
  platMat.clearCoat.roughness = 0.05;

  const waitMat = platMat.clone('wait');
  waitMat.albedoColor = c3('#1c130c');
  waitMat.alpha = 0.6;

  const emissive = (name: string, hex: string, k = 1) => {
    const m = new StandardMaterial(name, scene);
    m.disableLighting = true;
    m.emissiveColor = c3(hex).scale(k);
    m.fogEnabled = true;
    return m;
  };
  const rimMat = { ok: emissive('rim-ok', PAL.ok, 0.9), warn: emissive('rim-warn', PAL.warn), bad: emissive('rim-bad', PAL.bad), wait: emissive('rim-wait', PAL.pending, 0.8) };
  const [G1, G2] = o.gauges ?? ['cpu', 'mem'];
  const RED = o.gaugeRed ?? 0.85;
  const cpuMat = emissive('cpu', PAL.cpu, 1.1), memMat = emissive('mem', PAL.mem, 1.1);
  // Gauge tracks: a faint glass column for 100 %, so the filled part reads as a proportion
  const trackMat = new StandardMaterial('track', scene);
  trackMat.disableLighting = true;
  trackMat.emissiveColor = c3(PAL.text);
  trackMat.alpha = 0.13;

  // Tone mapping washes light colours out: the control room's pods start from deeper ones
  const podHex: Record<PodState, string> = controlRoom() ? { ...PAL, ok: '#86cf00', warn: '#ffae00', bad: '#ff2e0f', pending: '#ff7a00' } : PAL;
  const podMat = {} as Record<PodState, PBRMaterial>;
  for (const st of STATES) {
    const m = new PBRMaterial(`pod-${st}`, scene);
    const col = c3(podHex[st]);
    m.albedoColor = col.scale(0.35);
    m.metallic = 0;
    m.roughness = 0.3;
    m.environmentIntensity = 0.25;
    m.clearCoat.isEnabled = !o.lite;
    m.clearCoat.intensity = 0.6;
    m.emissiveColor = col;
    m.emissiveIntensity = st === 'done' || st === 'term' ? 0.12 : st === 'ok' ? 0.5 : 0.35;
    if (st === 'term') m.alpha = 0.45;
    podMat[st] = m;
  }

  // One template mesh per pod state, drawn as thin instances (thousands of pods in a few draw calls)
  const podMesh = {} as Record<PodState, Mesh>;
  const podIdx = {} as Record<PodState, string[]>;
  for (const st of STATES) {
    const m = o.shape === 'disk'
      ? CreateCylinder(`pods-${st}`, { height: POD_H, diameter: 0.66, tessellation: 24 }, scene)
      : CreateCapsule(`pods-${st}`, { height: POD_H, radius: 0.3, tessellation: 14, capSubdivisions: 4 }, scene);
    m.material = podMat[st];
    m.thinInstanceEnablePicking = true;
    m.isVisible = false;
    m.alwaysSelectAsActiveMesh = true;
    podMesh[st] = m;
    podIdx[st] = [];
    if (glow && (st === 'bad' || st === 'pending' || st === 'warn')) glow.addIncludedOnlyMesh(m);
  }

  const hubOk = CreatePolyhedron('hub-ok', { type: 1, size: 0.42 }, scene);
  const hubBad = CreatePolyhedron('hub-bad', { type: 1, size: 0.42 }, scene);
  hubOk.material = emissive('hubm-ok', PAL.link, 1.1);
  hubBad.material = emissive('hubm-bad', PAL.linkBad, 1.1);
  // Outside addresses: smaller and without glow, there can be many of them
  const hubExt = CreatePolyhedron('hub-ext', { type: 2, size: 0.32 }, scene);
  hubExt.material = emissive('hubm-ext', PAL.ext, 0.75);
  const hubIdx: { ok: string[]; bad: string[]; ext: string[] } = { ok: [], bad: [], ext: [] };
  for (const m of [hubOk, hubBad, hubExt]) { m.thinInstanceEnablePicking = true; m.isVisible = false; m.alwaysSelectAsActiveMesh = true; }
  // Flow dots, one mesh per verdict colour
  const flowDot = {} as Record<FlowVerdict, Mesh>;
  for (const v of VERDICTS) {
    const m = CreateSphere(`fdot-${v}`, { diameter: 0.2, segments: 6 }, scene);
    m.material = emissive(`fdotm-${v}`, FLOW_COLORS[v], 1.5);
    m.isPickable = false; m.isVisible = false; m.alwaysSelectAsActiveMesh = true;
    flowDot[v] = m;
  }

  const dot = CreateSphere('dot', { diameter: 0.16, segments: 6 }, scene);
  dot.material = emissive('dotm', PAL.link, 1.4);
  dot.isPickable = false;
  dot.isVisible = false;
  dot.alwaysSelectAsActiveMesh = true;

  const ring = CreateTorus('sel', { diameter: 1, thickness: 0.05, tessellation: 48 }, scene);
  ring.material = emissive('selm', '#ffffff', 1.2);
  ring.isPickable = false;
  ring.setEnabled(false);
  if (glow) {
    for (const m of [hubOk, hubBad, dot, ring, ...Object.values(flowDot)]) glow.addIncludedOnlyMesh(m);
  }

  // ── State ──
  const pods = new Map<string, PodVis>();
  const nodes = new Map<string, NodeVis>();
  const hubs = new Map<string, HubVis>();
  let waitVis: NodeVis | null = null;
  let lines: LinesMesh | null = null;
  let linkCount = 0;
  let links: { hub: string; pod: string; ready: boolean; phase: number }[] = [];
  let svcOn = true;
  type FlowVis = { f: Flow3D; phase: number };
  let flowList: FlowVis[] = [];
  let flowLines: LinesMesh | null = null;
  let flowFocus: Set<string> | null = null;
  let topY = TOP + POD_H;
  let framed = false;
  let sel: { kind: 'pod' | 'node' | 'svc'; id: string } | null = null;
  let fly: { target: Vector3; radius: number } | null = null;
  let extent = 20;
  let world: World = { nodes: [], pods: [], svcs: [], waiting: '' };

  const label = (name: string) => {
    const tex = new DynamicTexture(`lt-${name}`, { width: 512, height: 192 }, scene, true);
    tex.hasAlpha = true;
    const mat = new StandardMaterial(`lm-${name}`, scene);
    mat.diffuseTexture = tex;
    mat.emissiveTexture = tex;
    mat.useAlphaFromDiffuseTexture = true;
    mat.disableLighting = true;
    mat.backFaceCulling = false;
    const plane = CreatePlane(`l-${name}`, { width: 4, height: 1.5 }, scene);
    plane.material = mat;
    plane.rotation.x = Math.PI / 2;
    plane.isPickable = false;
    return { plane, tex };
  };
  const drawLabel = (v: NodeVis, title: string, sub: string, col: string, cpu: number | null = null, mem: number | null = null) => {
    const text = `${title}|${sub}|${col}|${cpu?.toFixed(2)}|${mem?.toFixed(2)}`;
    if (v.text === text) return;
    v.text = text;
    const g = v.tex.getContext() as CanvasRenderingContext2D;
    g.clearRect(0, 0, 512, 192);
    g.fillStyle = col;
    g.textBaseline = 'top';
    // Long node names: smaller font first, then an ellipsis
    let size = 46;
    g.font = `bold ${size}px ui-monospace, Menlo, monospace`;
    while (g.measureText(title).width > 500 && size > 26) { size -= 2; g.font = `bold ${size}px ui-monospace, Menlo, monospace`; }
    let t = title;
    while (g.measureText(t).width > 500 && t.length > 4) t = `${t.slice(0, -2)}…`;
    g.fillText(t, 6, 8 + (46 - size) / 2);
    g.font = '32px ui-monospace, Menlo, monospace';
    g.fillStyle = PAL.text;
    g.fillText(sub, 6, 64);
    // cpu / memory gauges drawn on the label: a dark track, the colour fill (red past 85 %), the value
    const gauge = (x: number, name: string, val: number, hue: string) => {
      g.font = 'bold 32px ui-monospace, Menlo, monospace';
      g.fillStyle = hue;
      g.fillText(name, x, 112);
      g.fillStyle = 'rgba(203,213,225,0.22)';
      g.fillRect(x + 66, 112, 100, 34);
      g.fillStyle = val > RED ? PAL.bad : hue;
      g.fillRect(x + 66, 112, 100 * Math.max(0.02, Math.min(1, val)), 34);
      g.fillStyle = '#f3f4f6';
      g.fillText(`${Math.round(val * 100)}%`, x + 174, 112);
    };
    if (cpu != null) gauge(6, G1, cpu, PAL.cpu);
    if (mem != null) gauge(262, G2, mem, PAL.memText);
    v.tex.update();
  };

  // Billboard over a gauge column: "cpu 34%" on a dark pill, always facing the camera
  const tag = (name: string): Tag => {
    const tex = new DynamicTexture(`tt-${name}`, { width: 256, height: 80 }, scene, true);
    tex.hasAlpha = true;
    const mat = new StandardMaterial(`tm-${name}`, scene);
    mat.diffuseTexture = tex;
    mat.emissiveTexture = tex;
    mat.useAlphaFromDiffuseTexture = true;
    mat.disableLighting = true;
    mat.fogEnabled = false;
    const plane = CreatePlane(`tp-${name}`, { width: 2, height: 0.62 }, scene);
    plane.material = mat;
    plane.billboardMode = Mesh.BILLBOARDMODE_ALL;
    plane.isPickable = false;
    return { plane, tex, text: '' };
  };
  const drawTag = (t: Tag, text: string, hue: string) => {
    if (t.text === text + hue) return;
    t.text = text + hue;
    const g = t.tex.getContext() as CanvasRenderingContext2D;
    g.clearRect(0, 0, 256, 80);
    g.fillStyle = 'rgba(5,8,12,0.85)';
    g.beginPath();
    // roundRect: Chrome 99+, Safari 16+; older browsers get square corners
    if (g.roundRect) g.roundRect(4, 6, 248, 68, 18); else g.rect(4, 6, 248, 68);
    g.fill();
    g.strokeStyle = hue; g.lineWidth = 4; g.stroke();
    let size = 40;
    g.font = `bold ${size}px ui-monospace, Menlo, monospace`;
    while (g.measureText(text).width > 232 && size > 16) { size -= 2; g.font = `bold ${size}px ui-monospace, Menlo, monospace`; }
    g.fillStyle = hue;
    g.textAlign = 'center'; g.textBaseline = 'middle';
    g.fillText(text, 128, 42);
    t.tex.update();
  };

  const makeNode = (name: string, wait = false): NodeVis => {
    const box = CreateBox(`node-${name}`, { size: 1 }, scene);
    box.material = wait ? waitMat : platMat;
    box.metadata = { node: name };
    // Neon frame round the platform: four thin bars (a solid plate would glow through the platform)
    const rim = [0, 1, 2, 3].map((i) => {
      const m = CreateBox(`rim-${name}-${i}`, { size: 1 }, scene);
      m.isPickable = false;
      if (glow) glow.addIncludedOnlyMesh(m);
      return m;
    });
    const cpu = CreateBox(`cpu-${name}`, { size: 1 }, scene);
    cpu.material = cpuMat; cpu.isPickable = false;
    const mem = CreateBox(`mem-${name}`, { size: 1 }, scene);
    mem.material = memMat; mem.isPickable = false;
    const track = (n: string) => { const t = CreateBox(n, { size: 1 }, scene); t.material = trackMat; t.isPickable = false; return t; };
    const cpuT = track(`cput-${name}`), memT = track(`memt-${name}`);
    const { plane, tex } = label(name);
    return { n: null as unknown as Node3D, box, rim, label: plane, tex, text: '', cpu, mem, cpuT, memT, cpuL: tag(`cpul-${name}`), memL: tag(`meml-${name}`), x: 0, z: 0 };
  };
  const dropNode = (v: NodeVis) => {
    for (const m of [v.box, ...v.rim, v.cpu, v.mem, v.cpuT, v.memT, v.label, v.cpuL.plane, v.memL.plane]) m.dispose(false, true);
    for (const t of [v.tex, v.cpuL.tex, v.memL.tex]) t.dispose();
  };

  const placeNode = (v: NodeVis, x: number, z: number, side: number) => {
    v.x = x; v.z = z;
    v.box.position.set(x, TOP / 2, z);
    v.box.scaling.set(side, TOP, side);
    const r = side / 2 + 0.12, w = 0.09;
    v.rim.forEach((m, i) => {
      const ns = i < 2;
      m.scaling.set(ns ? side + 0.33 : w, 0.07, ns ? w : side + 0.33);
      m.position.set(x + (ns ? 0 : i === 2 ? r : -r), 0.035, z + (ns ? (i === 0 ? r : -r) : 0));
    });
    v.label.position.set(x, 0.02, z - side / 2 - 0.3 - side * 0.19);
    v.label.scaling.set(side / 4, side / 4, 1);
  };
  const GAUGE_H = 4;
  const setBar = (m: Mesh, t: Mesh, l: Tag, v: number | null, x: number, z: number) => {
    for (const e of [m, t, l.plane]) e.setEnabled(v != null);
    if (v == null) return;
    const cpu = m.name.startsWith('cpu');
    const h = Math.max(0.04, Math.min(1, v)) * GAUGE_H;
    m.scaling.set(0.5, h, 0.5);
    m.position.set(x, h / 2, z);
    m.material = v > RED ? rimMat.bad : cpu ? cpuMat : memMat;
    t.scaling.set(0.58, GAUGE_H, 0.58);
    t.position.set(x, GAUGE_H / 2, z);
    l.plane.position.set(x, GAUGE_H + 0.45, z);
    const pc = v * 100;
    drawTag(l, `${cpu ? G1 : G2} ${pc > 0 && pc < 0.05 ? '<0.1' : pc > 0 && pc < 9.95 ? pc.toFixed(1) : Math.round(pc)}%`, v > RED ? PAL.badText : cpu ? PAL.cpu : PAL.memText);
  };

  // ── Layout ──
  function layout(w: World) {
    const byNode = new Map<string, Pod3D[]>();
    for (const p of w.pods) {
      const k = p.node && w.nodes.some((n) => n.name === p.node) ? p.node : '';
      (byNode.get(k) ?? byNode.set(k, []).get(k)!).push(p);
    }
    for (const l of byNode.values()) l.sort((a, b) => a.sort.localeCompare(b.sort));
    const maxH = Math.max(1, ...w.pods.map((p) => p.h));
    const layerH = POD_H * maxH + 0.12;
    const maxP = Math.max(1, ...[...byNode.values()].map((l) => l.length));
    const cols = Math.min(10, Math.max(3, Math.ceil(Math.sqrt(maxP))));
    const perLayer = cols * cols;
    const layers = Math.ceil(maxP / perLayer);
    const side = cols * SP + 1.3;
    const gap = side + 4.2;
    const hasWait = (byNode.get('')?.length ?? 0) > 0;
    const cells = w.nodes.length + (hasWait ? 1 : 0);
    const gcols = Math.max(1, Math.ceil(Math.sqrt(cells)));
    const grows = Math.max(1, Math.ceil(cells / gcols));
    const cellPos = (i: number) => [((i % gcols) - (gcols - 1) / 2) * gap, (Math.floor(i / gcols) - (grows - 1) / 2) * -gap];
    extent = Math.max(gcols, grows) * gap;
    topY = TOP + layers * layerH;

    // Platforms
    const seen = new Set<string>();
    w.nodes.forEach((n, i) => {
      seen.add(n.name);
      let v = nodes.get(n.name);
      if (!v) { v = makeNode(n.name); nodes.set(n.name, v); }
      v.n = n;
      const [x, z] = cellPos(i);
      placeNode(v, x, z, side);
      for (const m of v.rim) m.material = rimMat[n.state];
      drawLabel(v, n.name, n.sub, PAL[n.state], n.cpu, n.mem);
      // Behind the platform, side by side: they never hide the pods nor each other
      setBar(v.cpu, v.cpuT, v.cpuL, n.cpu, x + side / 2 - 2.3, z + side / 2 + 0.9);
      setBar(v.mem, v.memT, v.memL, n.mem, x + side / 2 - 0.2, z + side / 2 + 0.9);
    });
    for (const [k, v] of nodes) if (!seen.has(k)) { dropNode(v); nodes.delete(k); }
    if (hasWait) {
      if (!waitVis) waitVis = makeNode('~waiting', true);
      const [x, z] = cellPos(w.nodes.length);
      placeNode(waitVis, x, z, side);
      for (const m of waitVis.rim) m.material = rimMat.wait;
      drawLabel(waitVis, w.waiting, `${byNode.get('')!.length} pod(s)`, PAL.pending);
      for (const m of [waitVis.cpu, waitVis.mem, waitVis.cpuT, waitVis.memT, waitVis.cpuL.plane, waitVis.memL.plane]) m.setEnabled(false);
    } else if (waitVis) { dropNode(waitVis); waitVis = null; }

    // Pod goals
    const now = performance.now();
    const alive = new Set<string>();
    for (const [k, list] of byNode) {
      const v = k ? nodes.get(k)! : waitVis!;
      list.forEach((p, j) => {
        alive.add(p.id);
        const layer = Math.floor(j / perLayer), q = j % perLayer;
        const goal = new Vector3(
          v.x - ((cols - 1) / 2) * SP + (q % cols) * SP,
          TOP + (POD_H * p.h) / 2 + 0.02 + layer * layerH,
          v.z + ((cols - 1) / 2) * SP - Math.floor(q / cols) * SP,
        );
        let pv = pods.get(p.id);
        if (!pv) {
          // New pod: drops in from above its slot (instant on the first frame)
          const start = framed ? goal.add(new Vector3(0, 3, 0)) : goal.clone();
          pv = { p, pos: start, goal, s: framed ? 0 : 1, sGoal: 1, h: p.h, dead: false, born: now };
          pods.set(p.id, pv);
        }
        pv.p = p; pv.goal = goal; pv.dead = false; pv.sGoal = p.state === 'done' ? 0.7 : 1;
      });
    }
    for (const pv of pods.values()) if (!alive.has(pv.p.id) && !pv.dead) { pv.dead = true; pv.sGoal = 0; pv.goal = pv.goal.add(new Vector3(0, 2.5, 0)); }

    // Service hubs above the centroid of their pods; services without pods in a row behind the grid
    const hubY = topY + 4.5;
    const seenSvc = new Set<string>();
    links = [];
    let orphan = 0;
    const spots = new Map<string, number>();
    for (const s of w.svcs) {
      seenSvc.add(s.id);
      const own = s.pods.map((e) => pods.get(e.id)).filter((x): x is PodVis => !!x && !x.dead);
      let goal: Vector3;
      if (s.ext) {
        // Outside the cluster: on a ring round the platforms, placed by a hash of the name so it stays put
        let hsh = 0;
        for (const ch of s.id) hsh = (hsh * 31 + ch.charCodeAt(0)) >>> 0;
        const a = (hsh % 3600) / 3600 * Math.PI * 2;
        const rr = extent * 0.5 + 5;
        goal = new Vector3(Math.cos(a) * rr, topY + 1.5 + (hsh % 7) * 0.35, Math.sin(a) * rr);
      } else if (own.length) {
        goal = own.reduce((a, pv) => a.addInPlace(pv.goal), Vector3.Zero()).scaleInPlace(1 / own.length);
        goal.y = hubY + (own.length > 1 ? 0 : -1.5);
        // Hubs whose pods share a place go round in a small circle instead of piling up
        const key = `${Math.round(goal.x / 2)}|${Math.round(goal.z / 2)}`;
        const n = spots.get(key) ?? 0;
        spots.set(key, n + 1);
        // Labelled hubs need more room: their name tags must not overlap
        const r = o.hubLabels ? 2.6 : 1.6;
        if (n) { const a = n * 2.4; goal.x += Math.cos(a) * r; goal.z += Math.sin(a) * r; goal.y += n * (o.hubLabels ? 0.7 : 0.25); }
      } else {
        // No pod behind it: a red hub low down, in a row behind the platforms
        goal = new Vector3(-extent / 2 + (orphan % 24) * 1.6, TOP + 1.5, extent / 2 + 2 + Math.floor(orphan / 24) * 1.6);
        orphan++;
      }
      const bad = !s.ext && !s.pods.some((e) => e.ready);
      let h = hubs.get(s.id);
      if (!h) { h = { s, pos: framed ? goal.add(new Vector3(0, 4, 0)) : goal.clone(), goal, bad }; hubs.set(s.id, h); }
      h.s = s; h.goal = goal; h.bad = bad;
      if (o.hubLabels || s.ext) { h.tag ??= tag(`hub-${s.id}`); drawTag(h.tag, s.name, s.ext ? PAL.ext : bad ? PAL.badText : PAL.link); }
      if (!o.flows) for (const e of s.pods) if (pods.has(e.id) && links.length < MAX_LINKS) links.push({ hub: s.id, pod: e.id, ready: e.ready, phase: Math.random() });
    }
    for (const [k, h] of [...hubs]) if (!seenSvc.has(k)) { if (h.tag) { h.tag.plane.dispose(false, true); h.tag.tex.dispose(); } hubs.delete(k); }
    rebuildLines();
    const old = new Map(flowList.map((x) => [x.f.id, x.phase]));
    flowList = (w.flows ?? []).slice(0, MAX_LINKS).map((f) => ({ f, phase: old.get(f.id) ?? Math.random() }));
    rebuildFlows();

    if (!framed) { home(); framed = true; }
  }

  // ── Flows: arcs between two objects, brighter and busier with the volume ──
  const endPos = (e: Flow3D['from']): Vector3 | null => {
    if (e.kind === 'pod') { const p = pods.get(e.id); return p && !p.dead ? p.pos.add(new Vector3(0, (POD_H / 2) * p.s * p.h, 0)) : null; }
    if (e.kind === 'svc') { const h = hubs.get(e.id); return h ? h.pos : null; }
    const v = nodes.get(e.id);
    return v ? new Vector3(v.x, TOP + 0.05, v.z) : null;
  };
  const arcPoint = (a: Vector3, b: Vector3, f: number, out: Vector3) => {
    // quadratic Bézier, lifted in proportion to the distance (pods side by side still get a visible arc)
    const lift = 1.2 + Vector3.Distance(a, b) * 0.28;
    const mx = (a.x + b.x) / 2, my = Math.max(a.y, b.y) + lift, mz = (a.z + b.z) / 2;
    const u = 1 - f;
    out.set(u * u * a.x + 2 * u * f * mx + f * f * b.x, u * u * a.y + 2 * u * f * my + f * f * b.y, u * u * a.z + 2 * u * f * mz + f * f * b.z);
    return out;
  };
  function rebuildFlows() {
    flowLines?.dispose();
    flowLines = null;
    if (!flowList.length) return;
    const pts: Vector3[][] = [], cols: Color4[][] = [];
    for (const { f } of flowList) {
      const dim = flowFocus && !flowFocus.has(f.id);
      const c = Color4.FromHexString(FLOW_COLORS[f.verdict] + 'ff');
      c.a = dim ? 0.06 : 0.3 + 0.6 * Math.min(1, f.rate);
      pts.push(Array.from({ length: ARC + 1 }, () => Vector3.Zero()));
      cols.push(Array.from({ length: ARC + 1 }, () => c));
    }
    flowLines = CreateLineSystem('flows', { lines: pts, colors: cols, useVertexAlpha: true, updatable: true }, scene);
    flowLines.isPickable = false;
    flowLines.alwaysSelectAsActiveMesh = true;
    syncFlows();
  }
  function syncFlows() {
    if (!flowLines) return;
    const arr = new Float32Array(flowList.length * (ARC + 1) * 3);
    const p = new Vector3();
    flowList.forEach(({ f }, i) => {
      const a = endPos(f.from), b = endPos(f.to);
      if (!a || !b) return;
      for (let j = 0; j <= ARC; j++) arcPoint(a, b, j / ARC, p).toArray(arr, (i * (ARC + 1) + j) * 3);
    });
    flowLines.updateVerticesData(VertexBuffer.PositionKind, arr);
  }
  function writeFlowDots(t: number) {
    const per = {} as Record<FlowVerdict, number[]>;
    for (const v of VERDICTS) per[v] = [];
    if (!o.reducedMotion) {
      const p = new Vector3();
      for (const { f, phase } of flowList) {
        if (flowFocus && !flowFocus.has(f.id)) continue;
        const a = endPos(f.from), b = endPos(f.to);
        if (!a || !b) continue;
        // more and faster dots with more traffic; failed flows: a dot that never arrives
        const n = 1 + Math.round(Math.min(1, f.rate) * 5);
        const speed = 0.18 + 0.55 * Math.min(1, f.rate);
        for (let k = 0; k < n; k++) {
          let u = (t * speed + phase + k / n) % 1;
          if (f.verdict === 'dropped' || f.verdict === 'denied' || f.verdict === 'unreplied') u *= 0.55;
          arcPoint(a, b, u, p);
          Matrix.ComposeToRef(Vector3.OneReadOnly as Vector3, qId, p, tmpM);
          per[f.verdict].push(...tmpM.asArray());
        }
      }
    }
    for (const v of VERDICTS) {
      const m = flowDot[v];
      if (!per[v].length) { m.isVisible = false; continue; }
      m.thinInstanceSetBuffer('matrix', new Float32Array(per[v]), 16, false);
      m.isVisible = true;
    }
  }

  function rebuildLines() {
    lines?.dispose();
    lines = null;
    linkCount = links.length;
    if (!linkCount || !svcOn) return;
    const pts: Vector3[][] = [], cols: Color4[][] = [];
    const ok = Color4.FromHexString(`${PAL.link}66`), bad = Color4.FromHexString(`${PAL.linkBad}aa`);
    for (const l of links) {
      pts.push([Vector3.Zero(), Vector3.Zero()]);
      const c = l.ready ? ok : bad;
      cols.push([c, c]);
    }
    lines = CreateLineSystem('links', { lines: pts, colors: cols, useVertexAlpha: true, updatable: true }, scene);
    lines.isPickable = false;
    lines.alwaysSelectAsActiveMesh = true;
    syncLines();
  }

  const linkEnds = (l: (typeof links)[number]): [Vector3, Vector3] | null => {
    const h = hubs.get(l.hub), p = pods.get(l.pod);
    if (!h || !p) return null;
    return [h.pos, p.pos.add(new Vector3(0, (POD_H / 2) * p.s * p.h, 0))];
  };

  function syncLines() {
    if (!lines) return;
    const arr = new Float32Array(linkCount * 6);
    links.forEach((l, i) => {
      const e = linkEnds(l);
      if (!e) return;
      e[0].toArray(arr, i * 6);
      e[1].toArray(arr, i * 6 + 3);
    });
    lines.updateVerticesData(VertexBuffer.PositionKind, arr);
  }

  // ── Per-frame animation ──
  const tmpM = new Matrix(), tmpS = new Vector3(), qId = Quaternion.Identity();
  let last = performance.now();
  let dirty = true;

  function writeInstances(t: number) {
    const buckets = {} as Record<PodState, PodVis[]>;
    for (const st of STATES) buckets[st] = [];
    for (const pv of pods.values()) buckets[pv.dead ? 'term' : pv.p.state].push(pv);
    for (const st of STATES) {
      const list = buckets[st];
      const m = podMesh[st];
      podIdx[st] = list.map((pv) => pv.p.id);
      if (!list.length) { m.isVisible = false; continue; }
      const buf = new Float32Array(list.length * 16);
      list.forEach((pv, i) => {
        // Unready pods breathe a little so they catch the eye
        const wob = st === 'bad' && !o.reducedMotion ? 1 + 0.12 * Math.sin(t * 6 + i) : 1;
        tmpS.set(pv.s * wob, pv.s * pv.h * wob, pv.s * wob);
        Matrix.ComposeToRef(tmpS, qId, pv.pos, tmpM);
        tmpM.copyToArray(buf, i * 16);
      });
      m.thinInstanceSetBuffer('matrix', buf, 16, false);
      m.isVisible = true;
    }
    for (const [mesh, kind] of [[hubOk, 'ok'], [hubBad, 'bad'], [hubExt, 'ext']] as const) {
      const list = svcOn ? [...hubs.values()].filter((h) => (h.s.ext ? 'ext' : h.bad ? 'bad' : 'ok') === kind) : [];
      hubIdx[kind] = list.map((h) => h.s.id);
      if (!list.length) { mesh.isVisible = false; continue; }
      const buf = new Float32Array(list.length * 16);
      const rot = Quaternion.RotationAxis(Vector3.Up(), o.reducedMotion ? 0 : t * 0.8);
      list.forEach((h, i) => {
        tmpS.setAll(1);
        Matrix.ComposeToRef(tmpS, rot, h.pos, tmpM);
        tmpM.copyToArray(buf, i * 16);
      });
      mesh.thinInstanceSetBuffer('matrix', buf, 16, false);
      mesh.isVisible = true;
    }
  }

  function writeDots(t: number) {
    if (!svcOn || o.reducedMotion || !links.length) { dot.isVisible = false; return; }
    const ready = links.filter((l) => l.ready);
    if (!ready.length) { dot.isVisible = false; return; }
    const buf = new Float32Array(ready.length * 16);
    const p = new Vector3();
    ready.forEach((l, i) => {
      const e = linkEnds(l);
      const f = (t * 0.45 + l.phase) % 1;
      if (e) Vector3.LerpToRef(e[0], e[1], f, p); else p.set(0, -50, 0);
      Matrix.ComposeToRef(Vector3.OneReadOnly as Vector3, qId, p, tmpM);
      tmpM.copyToArray(buf, i * 16);
    });
    dot.thinInstanceSetBuffer('matrix', buf, 16, false);
    dot.isVisible = true;
  }

  scene.onBeforeRenderObservable.add(() => {
    const now = performance.now();
    const dt = Math.min(0.1, (now - last) / 1000);
    last = now;
    const t = now / 1000;
    const k = o.reducedMotion ? 1 : 1 - Math.exp(-dt * 5);
    let moving = false;
    for (const [id, pv] of pods) {
      if (Vector3.DistanceSquared(pv.pos, pv.goal) > 1e-5 || Math.abs(pv.s - pv.sGoal) > 1e-3 || Math.abs(pv.h - pv.p.h) > 1e-3) {
        moving = true;
        Vector3.LerpToRef(pv.pos, pv.goal, k, pv.pos);
        pv.s += (pv.sGoal - pv.s) * k;
        pv.h += (pv.p.h - pv.h) * k;
      }
      if (pv.dead && pv.s < 0.02) { pods.delete(id); moving = true; }
    }
    for (const h of hubs.values()) {
      if (Vector3.DistanceSquared(h.pos, h.goal) > 1e-5) { moving = true; Vector3.LerpToRef(h.pos, h.goal, k, h.pos); }
      if (h.tag) { h.tag.plane.setEnabled(svcOn); h.tag.plane.position.set(h.pos.x, h.pos.y + 0.85, h.pos.z); }
    }
    const pulse = o.reducedMotion ? 1 : 0.5 + 0.5 * Math.sin(t * 5);
    podMat.bad.emissiveIntensity = 0.5 + 0.9 * pulse;
    (rimMat.bad.emissiveColor = c3(PAL.bad).scale(0.5 + 0.7 * pulse));
    (hubBad.material as StandardMaterial).emissiveColor = c3(PAL.linkBad).scale(0.4 + 0.9 * pulse);

    writeInstances(t);
    if (moving || dirty) { syncLines(); syncFlows(); dirty = false; }
    writeDots(t);
    writeFlowDots(t);

    // Selection ring follows its object
    if (sel) {
      let p: Vector3 | null = null, d = 1;
      if (sel.kind === 'pod') { const pv = pods.get(sel.id); if (pv) { p = pv.pos.subtract(new Vector3(0, (POD_H * pv.h) / 2 - 0.05, 0)); d = 0.95; } }
      else if (sel.kind === 'svc') { const h = hubs.get(sel.id); if (h) { p = h.pos.clone(); d = 1.2; } }
      else { const v = nodes.get(sel.id); if (v) { p = new Vector3(v.x, TOP + 0.03, v.z); d = v.box.scaling.x * 1.45; } }
      ring.setEnabled(!!p);
      if (p) { ring.position.copyFrom(p); ring.scaling.setAll(d * (o.reducedMotion ? 1 : 1 + 0.05 * Math.sin(t * 4))); }
    } else ring.setEnabled(false);

    if (held.size) keyMove(dt);

    // Camera flight towards the selection
    if (fly) {
      const kk = 1 - Math.exp(-dt * 3.5);
      Vector3.LerpToRef(camera.target, fly.target, kk, camera.target);
      camera.radius += (fly.radius - camera.radius) * kk;
      if (Vector3.Distance(camera.target, fly.target) < 0.05 && Math.abs(camera.radius - fly.radius) < 0.1) fly = null;
    }
  });

  // ── Picking ──
  const pickAt = (x: number, y: number): Pick3D => {
    const hit = scene.pick(x, y, (m) => m.isPickable && m.isVisible && m.isEnabled());
    if (!hit?.hit || !hit.pickedMesh) return null;
    const m = hit.pickedMesh;
    const i = hit.thinInstanceIndex ?? -1;
    for (const st of STATES) if (m === podMesh[st] && i >= 0) {
      const pv = pods.get(podIdx[st][i]);
      return pv && !pv.dead ? { kind: 'pod', pod: pv.p } : null;
    }
    if ((m === hubOk || m === hubBad || m === hubExt) && i >= 0) {
      const h = hubs.get(hubIdx[m === hubBad ? 'bad' : m === hubExt ? 'ext' : 'ok'][i]);
      return h ? { kind: 'svc', svc: h.s } : null;
    }
    const nn = m.metadata?.node as string | undefined;
    if (nn && nodes.has(nn)) return { kind: 'node', node: nodes.get(nn)!.n };
    return null;
  };
  const pickKey = (p: Pick3D) => (p ? `${p.kind}:${p.kind === 'pod' ? p.pod.id : p.kind === 'svc' ? p.svc.id : p.node.name}` : '');
  let hoverAt = 0, hoverKey = '';
  scene.onPointerObservable.add((pi) => {
    if (pi.type === PointerEventTypes.POINTERDOWN) { fly = null; return; }
    if (pi.type === PointerEventTypes.POINTERMOVE) {
      const now = performance.now();
      if (now - hoverAt < 40) return;
      hoverAt = now;
      const p = pickAt(scene.pointerX, scene.pointerY);
      const key = pickKey(p);
      canvas.style.cursor = p ? 'pointer' : '';
      if (key !== hoverKey || p) { hoverKey = key; o.onHover(p, scene.pointerX, scene.pointerY); }
      return;
    }
    if (pi.type === PointerEventTypes.POINTERTAP) {
      const p = pickAt(scene.pointerX, scene.pointerY);
      if (!p) { sel = null; o.onSelect(null); return; }
      sel = { kind: p.kind, id: p.kind === 'pod' ? p.pod.id : p.kind === 'svc' ? p.svc.id : p.node.name };
      o.onSelect(p);
      if ((pi.event.detail ?? 1) >= 2 || p.kind === 'node') flyTo();
    }
  });
  canvas.addEventListener('pointerleave', () => { hoverKey = ''; o.onHover(null, 0, 0); canvas.style.cursor = ''; });

  function flyTo() {
    if (!sel) return;
    let target: Vector3 | null = null, radius = 14;
    if (sel.kind === 'pod') { const pv = pods.get(sel.id); if (pv) target = pv.goal.clone(); radius = 9; }
    else if (sel.kind === 'svc') { const h = hubs.get(sel.id); if (h) { target = h.goal.clone(); target.y = TOP; } radius = 18; }
    else { const v = nodes.get(sel.id); if (v) { target = new Vector3(v.x, TOP, v.z); radius = v.box.scaling.x * 2.4 + 6; } }
    if (target) fly = { target, radius };
  }

  function home() {
    fly = { target: new Vector3(0, TOP + 1, 0), radius: Math.max(12, extent * 1.05 + 8) };
    if (!framed) { camera.target.copyFrom(fly.target); camera.radius = fly.radius; fly = null; }
  }

  const onResize = () => engine.resize();
  window.addEventListener('resize', onResize);
  const ro = new ResizeObserver(onResize);
  ro.observe(canvas);
  let running = false;

  return {
    update(w) { world = w; layout(w); dirty = true; },
    select(kind, id, f = true) {
      sel = { kind, id };
      const p: Pick3D = kind === 'pod' ? (pods.get(id) ? { kind, pod: pods.get(id)!.p } : null)
        : kind === 'svc' ? (hubs.get(id) ? { kind, svc: hubs.get(id)!.s } : null)
        : nodes.get(id) ? { kind, node: nodes.get(id)!.n } : null;
      if (!p) { sel = null; return; }
      o.onSelect(p);
      if (f) flyTo();
    },
    showServices(on) { svcOn = on; rebuildLines(); },
    focusFlows(ids) { flowFocus = ids ? new Set(ids) : null; rebuildFlows(); },
    home,
    start() { if (!running) { running = true; last = performance.now(); engine.runRenderLoop(() => scene.render()); onResize(); } },
    stop() { running = false; engine.stopRenderLoop(); },
    info() {
      const gl = engine.getGlInfo();
      return `WebGL${engine.webGLVersion} · ${gl.renderer || gl.vendor}`;
    },
    dispose() {
      spinOffSub();
      spinOffCtl();
      envOff();
      bgOffSub();
      bgOffCtl();
      window.removeEventListener('resize', onResize);
      window.removeEventListener('keydown', onKeyDown, true);
      window.removeEventListener('keyup', onKeyUp, true);
      window.removeEventListener('pointerdown', onDown, true);
      window.removeEventListener('blur', onBlur);
      ro.disconnect();
      engine.stopRenderLoop();
      scene.dispose();
      engine.dispose();
      void world;
    },
  };
}
