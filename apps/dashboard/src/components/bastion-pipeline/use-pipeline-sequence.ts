'use client';

import { useEffect, useRef, useState } from 'react';
import { cycleDuration, stageAt, stageStart, stages } from './sequence';

/** One pausable clock; React updates only at stage boundaries, never per frame. */
export function usePipelineSequence() {
  const root = useRef<HTMLElement>(null);
  const elapsed = useRef(0);
  const seekVersion = useRef(0);
  const [stage, setStage] = useState(0);
  const [visible, setVisible] = useState(false);
  const [pageVisible, setPageVisible] = useState(true);
  const [paused, setPaused] = useState(true);
  const [reduced, setReduced] = useState(true);

  useEffect(() => {
    const media = window.matchMedia('(prefers-reduced-motion: reduce)');
    const syncMotion = () => setReduced(media.matches);
    const syncVisibility = () => setPageVisible(!document.hidden);
    syncMotion();
    syncVisibility();
    media.addEventListener('change', syncMotion);
    document.addEventListener('visibilitychange', syncVisibility);
    const observer = new IntersectionObserver(
      (entries) => {
        // Rapid scrolling or viewport changes can batch several observations.
        // Use the latest state so playback cannot retain an older offscreen result.
        const latest = entries.at(-1);
        if (latest) setVisible(latest.isIntersecting);
      },
      { threshold: 0 },
    );
    if (root.current) observer.observe(root.current);
    return () => {
      observer.disconnect();
      media.removeEventListener('change', syncMotion);
      document.removeEventListener('visibilitychange', syncVisibility);
    };
  }, []);

  const running = visible && pageVisible && !paused && !reduced;
  useEffect(() => {
    if (!running) return;
    let timer: ReturnType<typeof setTimeout>;
    const version = seekVersion.current;
    let started = performance.now();
    const tick = () => {
      const now = performance.now();
      elapsed.current = (elapsed.current + now - started) % cycleDuration;
      started = now;
      const next = stageAt(elapsed.current);
      setStage(next);
      timer = setTimeout(
        tick,
        Math.max(16, stageStart(next) + stages[next].duration - elapsed.current),
      );
    };
    tick();
    return () => {
      clearTimeout(timer);
      if (version === seekVersion.current) {
        elapsed.current = (elapsed.current + performance.now() - started) % cycleDuration;
      }
    };
  }, [running]);

  const select = (index: number) => {
    setPaused(true);
    seekVersion.current += 1;
    elapsed.current = stageStart(index);
    setStage(index);
  };

  return {
    root,
    stage: reduced ? 9 : stage,
    running,
    paused,
    reduced,
    select,
    toggle: () => setPaused((value) => !value),
  };
}
