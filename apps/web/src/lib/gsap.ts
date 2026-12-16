'use client';

import { gsap } from 'gsap';
import { Flip } from 'gsap/Flip';
import { ScrambleTextPlugin } from 'gsap/ScrambleTextPlugin';

let registered = false;

export function ensureGsap(): typeof gsap {
  if (typeof window !== 'undefined' && !registered) {
    gsap.registerPlugin(Flip, ScrambleTextPlugin);
    registered = true;
  }
  return gsap;
}

export function prefersReducedMotion(): boolean {
  if (typeof window === 'undefined') return false;
  return window.matchMedia('(prefers-reduced-motion: reduce)').matches;
}

export function scrambleTelemetry(el: HTMLElement | null, text: string): void {
  if (!el) return;
  if (prefersReducedMotion()) {
    el.textContent = text;
    return;
  }
  ensureGsap().to(el, {
    duration: 0.35,
    ease: 'none',
    scrambleText: {
      text,
      chars: 'upperCase',
      speed: 0.65,
    },
  });
}

export function attachMagnetic(el: HTMLElement, strength = 0.16): () => void {
  if (typeof window === 'undefined' || prefersReducedMotion()) return () => {};
  const fine = window.matchMedia('(hover: hover) and (pointer: fine)').matches;
  if (!fine) return () => {};

  ensureGsap();
  const xTo = gsap.quickTo(el, 'x', { duration: 0.45, ease: 'power3.out' });
  const yTo = gsap.quickTo(el, 'y', { duration: 0.45, ease: 'power3.out' });

  const onMove = (e: PointerEvent) => {
    if (e.pointerType !== 'mouse') return;
    const rect = el.getBoundingClientRect();
    xTo((e.clientX - (rect.left + rect.width / 2)) * strength);
    yTo((e.clientY - (rect.top + rect.height / 2)) * strength);
  };
  const onLeave = () => {
    xTo(0);
    yTo(0);
  };

  el.addEventListener('pointermove', onMove);
  el.addEventListener('pointerleave', onLeave);
  return () => {
    el.removeEventListener('pointermove', onMove);
    el.removeEventListener('pointerleave', onLeave);
  };
}

export { Flip, gsap };
