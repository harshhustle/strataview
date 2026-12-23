import { InjectionToken } from '@angular/core';

export const API_URL = new InjectionToken<string>('API_URL');
export const REPORTS_URL = new InjectionToken<string>('REPORTS_URL', { providedIn: 'root', factory: () => '/api/reports' });
