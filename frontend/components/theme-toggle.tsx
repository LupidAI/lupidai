"use client";
import { useTheme } from "next-themes";
import { useEffect, useState } from "react";
import { Button } from "@/components/ui/button";
import { Moon } from "@/components/animate-ui/icons/moon";
import { Sun } from "@/components/animate-ui/icons/sun";

export function ThemeToggle() {
  const { resolvedTheme, setTheme } = useTheme();
  const [mounted, setMounted] = useState(false);

  // Prevent hydration mismatch — only render the icon after mount
  useEffect(() => { setMounted(true); }, []);

  if (!mounted) {
    return (
      <Button variant="ghost" size="icon" disabled aria-hidden className="opacity-0 pointer-events-none">
        <span className="h-4 w-4" />
      </Button>
    );
  }

  const isDark = resolvedTheme === "dark";

  return (
    <Button
      variant="ghost"
      size="icon"
      onClick={() => setTheme(isDark ? "light" : "dark")}
      aria-label={isDark ? "Switch to light mode" : "Switch to dark mode"}
      title={isDark ? "Switch to light mode" : "Switch to dark mode"}
      className="relative text-fg-tertiary hover:text-fg-secondary transition-colors duration-150"
    >
      {/* Key-based remount triggers entrance animation on theme switch */}
      <span
        key={isDark ? "sun" : "moon"}
        className="flex items-center justify-center animate-in fade-in-0 zoom-in-90 duration-200"
      >
        {isDark ? (
          <Sun animateOnHover size={16} />
        ) : (
          <Moon animateOnHover animation="balancing" size={16} />
        )}
      </span>
      <span className="sr-only">
        {isDark ? "Switch to light mode" : "Switch to dark mode"}
      </span>
    </Button>
  );
}
