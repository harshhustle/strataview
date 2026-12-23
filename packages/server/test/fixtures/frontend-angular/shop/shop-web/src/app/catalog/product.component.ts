import { Component, inject, input } from '@angular/core';
import { HttpClient, httpResource } from '@angular/common/http';
import { webSocket } from 'rxjs/webSocket';
import { environment } from '@env/environment';
import { ApiService } from '../core/api.service';
import { REPORTS_URL } from '../core/tokens';

@Component({ selector: 'app-product', template: '<p>{{ product.value() }}</p>' })
export class ProductComponent {
  readonly id = input.required<string>();
  private readonly api = inject(ApiService);
  private readonly http = inject(HttpClient);
  private readonly reports = inject(REPORTS_URL);
  readonly product = httpResource<{ name: string }>(() => `/api/products/${this.id()}`);
  private readonly live$ = webSocket<{ price: number }>(environment.wsUrl);

  all() {
    return this.api.get('/products');
  }

  review(stars: number) {
    return this.api.post(`/products/${this.id()}/reviews`, { stars });
  }

  stock(sku: string) {
    return this.http.get('api/stock/' + sku);
  }

  daily() {
    return this.http.get(`${this.reports}/daily`);
  }

  labels() {
    return this.http.get('./assets/labels.json');
  }

  charge(card: string) {
    return this.http.post('https://api.stripe.com/v1/tokens', { card });
  }
}
