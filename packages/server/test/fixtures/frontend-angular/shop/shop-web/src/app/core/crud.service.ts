import { HttpClient } from '@angular/common/http';

export abstract class CrudService<T> {
  protected abstract resource: string;
  constructor(protected http: HttpClient) {}

  list() {
    return this.http.get<T[]>(`/api/${this.resource}`);
  }

  one(id: string) {
    return this.http.get<T>(`/api/${this.resource}/${id}`);
  }
}
