import { UseGuards } from '@nestjs/common';
import { ConnectedSocket, MessageBody, SubscribeMessage, WebSocketGateway } from '@nestjs/websockets';
import { Socket } from 'socket.io';
import { WsJwtGuard } from './ws-jwt.guard';

@UseGuards(WsJwtGuard)
@WebSocketGateway({ namespace: 'feed' })
export class FeedGateway {
  handleConnection(client: Socket) {
    client.join('all');
    client.emit('snapshot', { balance: 1 });
  }

  @SubscribeMessage('ping')
  onPing(@MessageBody() dto: PingDto) {
    return dto.x;
  }
}
