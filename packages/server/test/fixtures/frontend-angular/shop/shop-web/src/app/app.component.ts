import { Component } from '@angular/core';
import { ProductComponent } from './catalog/product.component';

@Component({ selector: 'app-root', imports: [ProductComponent], template: '<app-product id="1" />' })
export class AppComponent {}
