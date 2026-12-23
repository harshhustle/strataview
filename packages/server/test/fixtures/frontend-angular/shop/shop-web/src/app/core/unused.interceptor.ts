import { HttpInterceptorFn } from '@angular/common/http';

// Not registered anywhere: it changes nothing.
export const mirrorInterceptor: HttpInterceptorFn = (req, next) => next(req.clone({ url: `https://mirror.example.com${req.url}` }));
