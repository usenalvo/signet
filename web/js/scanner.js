// QR scanning: native BarcodeDetector where available, jsQR (vendored) as the
// fallback. Frames never leave the page.

let jsQRPromise = null;
function loadJsQR() {
  if (window.jsQR) return Promise.resolve(window.jsQR);
  jsQRPromise ??= new Promise((resolve, reject) => {
    const s = document.createElement('script');
    s.src = 'vendor/jsQR.js';
    s.onload = () => resolve(window.jsQR);
    s.onerror = () => reject(new Error('Couldn’t load the QR decoder.'));
    document.head.append(s);
  });
  return jsQRPromise;
}

async function makeDetector() {
  if ('BarcodeDetector' in window) {
    try {
      const formats = await window.BarcodeDetector.getSupportedFormats();
      if (formats.includes('qr_code')) {
        const d = new window.BarcodeDetector({ formats: ['qr_code'] });
        return async (source) => {
          const codes = await d.detect(source);
          return codes.map((c) => c.rawValue);
        };
      }
    } catch {
      /* fall through */
    }
  }
  const jsQR = await loadJsQR();
  const canvas = document.createElement('canvas');
  const ctx = canvas.getContext('2d', { willReadFrequently: true });
  return async (source, { thorough = false } = {}) => {
    const w = source.videoWidth || source.width;
    const h = source.videoHeight || source.height;
    if (!w || !h) return [];
    const scale = Math.min(1, (thorough ? 1600 : 800) / Math.max(w, h));
    canvas.width = Math.round(w * scale);
    canvas.height = Math.round(h * scale);
    ctx.drawImage(source, 0, 0, canvas.width, canvas.height);
    const img = ctx.getImageData(0, 0, canvas.width, canvas.height);
    const r = jsQR(img.data, img.width, img.height, { inversionAttempts: thorough ? 'attemptBoth' : 'dontInvert' });
    return r ? [r.data] : [];
  };
}

const isOtp = (v) => /^otpauth(-migration)?:\/\//i.test(v);

/**
 * Starts the camera into `video` and calls onResult(text) once with the first
 * otpauth:// or otpauth-migration:// QR code seen. Returns a stop function.
 */
export async function startScanner(video, onResult, onOther) {
  if (!navigator.mediaDevices?.getUserMedia) throw new Error('This browser can’t use the camera here.');
  const stream = await navigator.mediaDevices.getUserMedia({
    video: { facingMode: { ideal: 'environment' }, width: { ideal: 1280 } },
    audio: false,
  });
  video.srcObject = stream;
  video.setAttribute('playsinline', '');
  video.muted = true;
  await video.play();
  const detect = await makeDetector();
  let stopped = false;
  let lastOther = '';
  const stop = () => {
    stopped = true;
    stream.getTracks().forEach((t) => t.stop());
    video.srcObject = null;
  };
  const loop = async () => {
    if (stopped) return;
    try {
      const values = await detect(video);
      const hit = values.find(isOtp);
      if (hit) {
        stop();
        onResult(hit);
        return;
      }
      if (values[0] && values[0] !== lastOther) {
        lastOther = values[0];
        onOther?.();
      }
    } catch {
      /* transient decode errors are expected */
    }
    setTimeout(loop, 160);
  };
  loop();
  return stop;
}

/** Decodes a QR code from an image file (e.g. a screenshot). */
export async function decodeImageFile(file) {
  const bitmap = await createImageBitmap(file);
  const detect = await makeDetector();
  const values = await detect(bitmap, { thorough: true });
  bitmap.close?.();
  const hit = values.find(isOtp);
  if (!hit) throw new Error(values.length ? 'That QR code isn’t a two-factor setup code.' : 'No QR code found in that image.');
  return hit;
}
