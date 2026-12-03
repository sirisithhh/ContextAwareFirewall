import { lazy, Suspense, useEffect } from "react";
import { BrowserRouter, Outlet, Route, Routes, useLocation } from "react-router-dom";
import { SiteNav } from "@/components/site/SiteNav";
import { SiteFooter } from "@/components/site/SiteFooter";
import Home from "@/pages/Home";
import NotFound from "@/pages/NotFound";

const Demo = lazy(() => import("@/pages/Demo"));
const Results = lazy(() => import("@/pages/Results"));
const Method = lazy(() => import("@/pages/Method"));

function ScrollToTop() {
  const { pathname } = useLocation();
  useEffect(() => {
    window.scrollTo(0, 0);
  }, [pathname]);
  return null;
}

function Layout() {
  return (
    <>
      <a href="#main" className="sr-only focus:not-sr-only focus:fixed focus:left-2 focus:top-2 focus:z-50 focus:rounded-md focus:bg-surface-2 focus:px-3 focus:py-2 focus:text-sm">
        Skip to content
      </a>
      <ScrollToTop />
      <SiteNav />
      <main id="main" className="min-h-[60vh]">
        <Suspense fallback={<div className="mx-auto max-w-6xl px-4 py-20 text-sm text-muted-foreground">Loading…</div>}>
          <Outlet />
        </Suspense>
      </main>
      <SiteFooter />
    </>
  );
}

export default function App() {
  return (
    <BrowserRouter>
      <Routes>
        <Route element={<Layout />}>
          <Route index element={<Home />} />
          <Route path="demo" element={<Demo />} />
          <Route path="results" element={<Results />} />
          <Route path="method" element={<Method />} />
          <Route path="*" element={<NotFound />} />
        </Route>
      </Routes>
    </BrowserRouter>
  );
}
