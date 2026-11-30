import { execFile } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import express from 'express';
import type { Request, Response, NextFunction } from 'express';
import {
  BUILTIN_TEST_CASES,
  analyzeUrlFallback,
  type AnalysisResponse,
  type ValidationErrorResponse,
} from './src/shared/urlAnalyzer.ts';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const PORT = Number(process.env.PORT || 3000);
const DETECTOR_PATH = path.resolve(__dirname, 'detector.py');

function runPythonDetector(url: string): Promise<AnalysisResponse | ValidationErrorResponse> {
  return new Promise((resolve, reject) => {
    const child = execFile(
      'python3',
      [DETECTOR_PATH, '--cli'],
      { timeout: 3000, maxBuffer: 1024 * 1024 },
      (error, stdout) => {
        if (stdout && stdout.trim()) {
          try {
            const parsed = JSON.parse(stdout) as AnalysisResponse | ValidationErrorResponse;
            resolve(parsed);
            return;
          } catch {
            // Fall through to reject
          }
        }
        if (error) {
          reject(error);
          return;
        }
        reject(new Error('Empty output from Python detector'));
      }
    );

    if (child.stdin) {
      child.stdin.write(JSON.stringify({ url }));
      child.stdin.end();
    }
  });
}

async function startServer() {
  const app = express();
  app.use(express.json({ limit: '32kb' }));

  app.get('/api/health', (_req: Request, res: Response) => {
    res.json({
      status: 'ok',
      service: 'suspicious-url-detection',
      python_detector_present: fs.existsSync(DETECTOR_PATH),
      active_network_fetch: false,
    });
  });

  app.get('/api/test-cases', (_req: Request, res: Response) => {
    res.json({ test_cases: BUILTIN_TEST_CASES });
  });

  app.post('/api/analyze', async (req: Request, res: Response) => {
    const body = req.body as Record<string, unknown> | undefined;
    if (!body || typeof body !== 'object' || Array.isArray(body)) {
      res.status(400).json({
        valid: false,
        error: 'Malformed JSON payload. Expected an object like {"url": "https://example.com"}.',
      });
      return;
    }

    if (!Object.prototype.hasOwnProperty.call(body, 'url')) {
      res.status(400).json({
        valid: false,
        error: "Missing 'url' field in request payload.",
      });
      return;
    }

    const rawUrl = body.url;
    if (typeof rawUrl !== 'string') {
      res.status(400).json({
        valid: false,
        error: 'URL input must be a text string.',
      });
      return;
    }

    try {
      const pyResult = await runPythonDetector(rawUrl);
      if (!pyResult.valid) {
        res.status(400).json(pyResult);
        return;
      }
      res.json({ ...pyResult, engine: 'python-detector' });
    } catch {
      const fallbackResult = analyzeUrlFallback(rawUrl);
      if (!fallbackResult.valid) {
        res.status(400).json(fallbackResult);
        return;
      }
      res.json({ ...fallbackResult, engine: 'node-fallback' });
    }
  });

  // Handle malformed JSON bodies cleanly without crashing
  app.use((err: unknown, req: Request, res: Response, next: NextFunction) => {
    if (req.path.startsWith('/api/')) {
      if (err instanceof SyntaxError) {
        res.status(400).json({
          valid: false,
          error: 'Invalid JSON syntax in request body.',
        });
        return;
      }
      res.status(500).json({
        valid: false,
        error: 'An internal analysis error occurred.',
      });
      return;
    }
    next(err);
  });

  if (process.env.NODE_ENV !== 'production') {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(__dirname, 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req: Request, res: Response) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`Suspicious URL Detection server running on http://localhost:${PORT}`);
  });
}

startServer();
