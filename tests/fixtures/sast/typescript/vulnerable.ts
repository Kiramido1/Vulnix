import { Request, Response } from 'express';
import { exec } from 'child_process';
import { Component } from '@angular/core';
import { DomSanitizer, SafeHtml } from '@angular/platform-browser';

interface Query { id: string; name?: string }

export async function getUser(req: Request, res: Response): Promise<void> {
  const id: string = req.query.id as string;
  const rows = await db.query<User>(`SELECT * FROM users WHERE id = ${id}`);
  res.json(rows);
}

export function run(req: Request, res: Response): void {
  const host: string = req.body.host;
  exec(`ping -c 1 ${host}`);
}

export class Preview {
  private readonly apiKey: string = 'sk_live_51Habcdefghij';

  constructor(private sanitizer: DomSanitizer) {}

  trust(html: string): SafeHtml {
    return this.sanitizer.bypassSecurityTrustHtml(html);
  }

  show(el: HTMLElement, html: string): void {
    el.innerHTML = html;
  }
}

export function token(): string {
  const resetToken: string = Math.random().toString(36);
  return resetToken;
}

export function leave(req: Request, res: Response): void {
  const next = req.query.next as string;
  res.redirect(next);
}
