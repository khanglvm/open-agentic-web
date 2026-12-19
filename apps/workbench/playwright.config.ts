import { defineConfig } from "@playwright/test";

export default defineConfig({
  testDir: "./e2e",
  timeout: 45_000,
  retries: 0,
  use: {
    baseURL: "http://127.0.0.1:4174",
    headless: true,
    launchOptions: {
      executablePath:
        "/Volumes/Bulk/cache/ms-playwright/chromium-1255/chrome-mac-arm64/Google Chrome for Testing.app/Contents/MacOS/Google Chrome for Testing",
    },
  },
  webServer: {
    command:
      "node -e 'import(\"node:http\").then(async ({createServer})=>{const fs=await import(\"node:fs\");const path=await import(\"node:path\");const root=path.resolve(\"dist\");const mime={\".html\":\"text/html; charset=utf-8\",\".js\":\"text/javascript; charset=utf-8\",\".mjs\":\"text/javascript; charset=utf-8\",\".css\":\"text/css; charset=utf-8\",\".json\":\"application/json; charset=utf-8\",\".svg\":\"image/svg+xml\",\".png\":\"image/png\"};createServer((req,res)=>{const clean=(req.url||\"/\").split(\"?\")[0];let fp=path.join(root,clean===\"/\"?\"index.html\":clean);if(fs.existsSync(fp)&&fs.statSync(fp).isDirectory())fp=path.join(fp,\"index.html\");if(!fs.existsSync(fp)){res.writeHead(404,{\"Access-Control-Allow-Origin\":\"*\"});res.end(\"Not found\");return;}res.writeHead(200,{\"Content-Type\":mime[path.extname(fp)]||\"application/octet-stream\",\"Access-Control-Allow-Origin\":\"*\"});fs.createReadStream(fp).pipe(res);}).listen(4174,\"127.0.0.1\");})'",
    url: "http://127.0.0.1:4174",
    reuseExistingServer: false,
    timeout: 15_000,
  },
});
