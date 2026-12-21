/* A small studio for one 3D object, drawn on the graphics card from maths alone: no models, images or libraries.
   Each page brings its own object. It turns with the pointer, rests when off screen, and holds still for
   anyone who prefers less motion. © Masked Group 2026. */
const STUDIO = `
precision highp float;
uniform vec2 r, m; uniform float t;
#define S smoothstep
float ID; // which part of the object was hit
mat2 R(float a){ float c = cos(a), s = sin(a); return mat2(c, -s, s, c); }
float h1(vec2 p){ return fract(sin(dot(p, vec2(41.3, 289.1)))*43758.5); }
float ns(vec2 p){ vec2 i = floor(p), f = fract(p); f = f*f*(3.-2.*f); return mix(mix(h1(i), h1(i+vec2(1,0)), f.x), mix(h1(i+vec2(0,1)), h1(i+vec2(1,1)), f.x), f.y); }
float sm(float a, float b, float k){ float h = max(k-abs(a-b), 0.)/k; return min(a, b) - h*h*k*.25; }
float bx(vec3 p, vec3 b, float q){ vec3 d = abs(p)-b+q; return length(max(d, 0.)) + min(max(d.x, max(d.y, d.z)), 0.) - q; }
float cy(vec3 p, float rad, float hz, float q){ vec2 d = vec2(length(p.xy)-rad, abs(p.z)-hz) + q; return min(max(d.x, d.y), 0.) + length(max(d, 0.)) - q; }
float to(vec3 p, float a, float b){ return length(vec2(length(p.xy)-a, p.z)) - b; }
float cap(vec3 p, vec3 a, vec3 b, float q){ vec3 u = p-a, v = b-a; return length(u - v*clamp(dot(u, v)/dot(v, v), 0., 1.)) - q; }
float ex(float d, float z, float hz, float q){ vec2 w = vec2(d, abs(z)-hz) + q; return min(max(w.x, w.y), 0.) + length(max(w, 0.)) - q; }
float star(vec2 p, float R0, float k){ const float a = .62831853; p = R(3.14159265/2.)*p; float b = mod(atan(p.y, p.x) + a, 2.*a) - a; p = length(p)*vec2(cos(b), abs(sin(b))); vec2 A = vec2(R0, 0.), B = R0*k*vec2(cos(a), sin(a)), e = B-A, w = p-A; float h = clamp(dot(w, e)/dot(e, e), 0., 1.); return length(w-e*h)*sign(e.x*w.y - e.y*w.x)*-1.; }
void put(inout float d, float e, float id){ if (e < d) { d = e; ID = id; } }
struct Mat { vec3 c; float shine, metal, glow; };
//SCENE//
vec3 nor(vec3 p){ vec2 e = vec2(.0012, -.0012); return normalize(e.xyy*map(p+e.xyy) + e.yyx*map(p+e.yyx) + e.yxy*map(p+e.yxy) + e.xxx*map(p+e.xxx)); }
void main(){
  vec2 u = (gl_FragCoord.xy - .5*r)/min(r.x, r.y);
  vec3 o = vec3(0., 0., 5.), d = normalize(vec3(u*.62, -1.));
  float b = dot(o, d), c = b*b - dot(o, o) + 2.6;
  if (c < 0.) { gl_FragColor = vec4(0.); return; }
  float x = -b - sqrt(c), far = -b + sqrt(c), near = 1e3, h = 0.; bool hit = false;
  for (int i = 0; i < 80; i++) { h = map(o + d*x); near = min(near, h/x); if (h < .0012) { hit = true; break; } x += h*STEP; if (x > far) break; }
  float a = hit ? 1. : S(.0032, .0004, near);
  if (a <= 0.) { gl_FragColor = vec4(0.); return; }
  vec3 p = o + d*x, n = nor(p); map(p); Mat q = mat(p, n, ID);
  float ao = clamp(.35 + map(p + n*.12)*3.2 + map(p + n*.32)*.9, 0., 1.);
  vec3 L = normalize(vec3(-.5, .8, .75)), e = reflect(d, n);
  float dif = clamp(dot(n, L), 0., 1.), wrap = .5 + .5*dot(n, L), fr = pow(1. - clamp(-dot(d, n), 0., 1.), 4.);
  // two soft boxes, a rim light and a horizon: enough for metal to read as metal
  float box1 = S(.55, .95, dot(e, normalize(vec3(-.6, .75, .45)))), box2 = S(.80, .97, dot(e, normalize(vec3(.9, .15, .35)))), hor = S(-.25, .3, e.y);
  vec3 env = mix(LOW, HIGH, hor) + box1*1.15 + box2*.55*TINT;
  vec3 col = q.c*(1.-q.metal)*(wrap*.75 + dif*.55)*ao + env*mix(vec3(.05 + .5*fr), q.c, q.metal)*q.shine*mix(ao, 1., .35);
  col += pow(clamp(dot(e, L), 0., 1.), 48.)*q.shine*.55 + fr*.22*TINT + q.c*q.glow;
  col = col/(1. + max(max(col.r, max(col.g, col.b)) - .85, 0.));
  gl_FragColor = vec4(col*a, a);
}`;

const SCENE = { light: ['.01,.08,.05', '.70,1.,.85', '.3,1.,.6'], step: 0.7, glsl: `
float sh(vec2 p){ p.x = abs(p.x); p.y += .05; float top = p.y - .82 + p.x*p.x*.25 - .10*S(.25, 0., p.x); float side = p.x - .74*sqrt(clamp(1. - pow(max(-p.y + .10, 0.)/1.16, 1.7), 0., 1.)); return max(max(top*.9, side*.8), -p.y - 1.04); }
float map(vec3 p){ p.yz *= R(m.y*.4); p.xz *= R(.45*sin(t*.5) + m.x*.8); ID = 0.; float s = sh(p.xy); float d = ex(s, p.z + p.x*p.x*.22, .09, .03)*.85; put(d, ex(abs(s + .07) - .035, p.z + p.x*p.x*.22 - .08, .04, .015)*.85, 1.); float y = 0., x = p.x; y = -.05 + .42*exp(-pow((x + .02)*9., 2.)) - .30*exp(-pow((x - .17)*10., 2.)) + .10*exp(-pow((x + .24)*8., 2.)); float w = max(abs(p.y - y)*.35 - .013, abs(x) - .56); put(d, max(w, abs(p.z + x*x*.22 - .10) - .035)*.8, 2.); return d; }
Mat mat(vec3 p, vec3 n, float id){ if (id > 1.5) return Mat(vec3(.25,1.,.62), .8, 0., .35 + 1.0*exp(-pow((p.x + .75 - mod(t*.75, 1.9))*3.6, 2.))); if (id > .5) return Mat(vec3(.75,.90,.84), 1., 1., 0.); return Mat(vec3(.06,.24,.18), 1., .55, 0.); }` };

export function mountStage(canvas) {
  const s = SCENE, gl = canvas.getContext('webgl', { premultipliedAlpha: true, antialias: false, powerPreference: 'low-power' });
  if (!gl) { canvas.hidden = true; return () => {}; }
  const make = (type, src) => { const x = gl.createShader(type); gl.shaderSource(x, src); gl.compileShader(x); if (!gl.getShaderParameter(x, gl.COMPILE_STATUS)) console.error(gl.getShaderInfoLog(x)); return x; };
  const frag = STUDIO.replace('//SCENE//', s.glsl).replace('STEP', s.step.toFixed(2)).replace(/\bLOW\b/g, `vec3(${s.light[0]})`).replace(/\bHIGH\b/g, `vec3(${s.light[1]})`).replace(/\bTINT\b/g, `vec3(${s.light[2]})`);
  const p = gl.createProgram();
  gl.attachShader(p, make(gl.VERTEX_SHADER, 'attribute vec2 a; void main(){ gl_Position = vec4(a, 0., 1.); }'));
  gl.attachShader(p, make(gl.FRAGMENT_SHADER, frag));
  gl.linkProgram(p); gl.useProgram(p);
  gl.bindBuffer(gl.ARRAY_BUFFER, gl.createBuffer());
  gl.bufferData(gl.ARRAY_BUFFER, new Float32Array([-1, -1, 3, -1, -1, 3]), gl.STATIC_DRAW);
  const a = gl.getAttribLocation(p, 'a'); gl.enableVertexAttribArray(a); gl.vertexAttribPointer(a, 2, gl.FLOAT, false, 0, 0);
  const [ur, um, ut] = ['r', 'm', 't'].map((n) => gl.getUniformLocation(p, n));
  const still = matchMedia('(prefers-reduced-motion: reduce)');
  let raf = 0, seen = true, want = [0, 0], at = [0, 0], scale = 1, slow = 0, last = 0, drawn = false;
  const draw = (now) => {
    raf = 0;
    if (!(still.matches && drawn)) {
      // drops to a smaller picture on slow graphics rather than stuttering
      if (last && now - last > 34) { if (++slow > 20 && scale > 0.45) { scale *= 0.8; slow = 0; } } else slow = Math.max(0, slow - 1);
      last = now;
      const k = Math.min(devicePixelRatio || 1, 1.5) * scale, w = Math.max(1, Math.round(canvas.clientWidth * k)), h = Math.max(1, Math.round(canvas.clientHeight * k));
      if (canvas.width !== w || canvas.height !== h) { canvas.width = w; canvas.height = h; gl.viewport(0, 0, w, h); }
      at = at.map((v, i) => v + (want[i] - v) * 0.07);
      gl.uniform2f(ur, w, h); gl.uniform2f(um, at[0], at[1]); gl.uniform1f(ut, still.matches ? 1.2 : now / 1000);
      gl.drawArrays(gl.TRIANGLES, 0, 3); drawn = true;
    }
    go();
  };
  const go = () => { if (!raf && seen && !document.hidden) raf = requestAnimationFrame(draw); };
  const move = (e) => { if (e.pointerType !== 'touch') want = [e.clientX / innerWidth - 0.5, e.clientY / innerHeight - 0.5]; };
  const again = () => { drawn = false; last = 0; go(); };
  const io = new IntersectionObserver(([e]) => { seen = e.isIntersecting; last = 0; go(); });
  io.observe(canvas); addEventListener('pointermove', move, { passive: true }); addEventListener('resize', again); document.addEventListener('visibilitychange', again);
  return () => { cancelAnimationFrame(raf); io.disconnect(); removeEventListener('pointermove', move); removeEventListener('resize', again); document.removeEventListener('visibilitychange', again); gl.getExtension('WEBGL_lose_context')?.loseContext(); };
}
