import { Injectable } from '@angular/core';
import { HttpClient } from '@angular/common/http';
import { CrudService } from '@app/core/crud.service';

@Injectable({ providedIn: 'root' })
export class CustomerService extends CrudService<{ id: string }> {
  protected resource = 'customers';
  constructor(http: HttpClient) {
    super(http);
  }
}
