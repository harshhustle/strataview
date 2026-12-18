import { Injectable } from '@nestjs/common';
import { Cron } from '@nestjs/schedule';
import { EventPattern } from '@nestjs/microservices';

@Injectable()
export class JobsService {
  constructor(private readonly pool: any) {}

  @Cron('0 0 * * *')
  async cleanup() {
    await this.pool.query('DELETE FROM notifications WHERE sent = true');
  }

  @EventPattern('orders')
  async onOrder(data: any) {
    await this.pool.query('INSERT INTO notifications (body) VALUES ($1)', [data]);
  }
}
