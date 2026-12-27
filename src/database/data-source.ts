import 'reflect-metadata';
import { DataSource } from 'typeorm';
import { buildDataSourceOptions } from './data-source-options';

export default new DataSource(
  buildDataSourceOptions({
    databasePath: process.env.DATABASE_PATH || 'data/dev.sqlite',
  }),
);
