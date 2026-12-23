import { Injectable } from '@angular/core';
import { map } from 'rxjs';
import { ApiService } from '@app/core/api.service';

@Injectable({ providedIn: 'root' })
export class OrderService {
  constructor(private api: ApiService) {}

  list() {
    return this.api.get<{ items: unknown[] }>('/orders').pipe(map((r) => r.items));
  }

  create(sku: string, qty: number) {
    return this.api.post('/orders', { sku, qty });
  }

  cancel(id: string) {
    return this.api.delete(`orders/${id}`);
  }
}
